from __future__ import annotations

import asyncio
import json
import socket
from pathlib import Path
from typing import Any, cast
from unittest.mock import AsyncMock, MagicMock

import pytest

from my_claude.core.app import CoreApp
from my_claude.core.auth import AuthManager, generate_token, hash_token
from my_claude.core.bus.envelope import FORBIDDEN, INVALID_PARAMS, HandlerError
from my_claude.core.bus.events import (
    LlmTokenEvent,
    PermissionRequestedEvent,
    RunFinishedEvent,
    RunStartedEvent,
    SubagentFinishedEvent,
    SubagentStartedEvent,
)
from my_claude.core.session.manager import SessionManager
from my_claude.core.session.store import SessionStore
from my_claude.core.transport.ipc_broadcaster import IpcEventBroadcaster
from my_claude.core.transport.socket_client import IpcError, SocketClient
from my_claude.core.transport.socket_server import SocketServer


def _make_writer() -> asyncio.StreamWriter:
    writer = MagicMock(spec=asyncio.StreamWriter)
    writer.drain = AsyncMock()
    return cast(asyncio.StreamWriter, writer)


def _sent_events(writer: asyncio.StreamWriter) -> list[dict[str, Any]]:
    mock = cast(MagicMock, writer)
    out: list[dict[str, Any]] = []
    for call in mock.write.call_args_list:
        payload = json.loads(call[0][0].rstrip(b"\n"))
        out.append(payload["event"])
    return out


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


# 功能：验证首个 llm.token 事件即可按 session:<id> 精准路由，双会话并发零串台
# 设计：在发出 run.started(含 session_id) 与 bind_run 后交替推送两路 token，断言每个 writer 仅收到己方事件
async def test_session_scope_routes_first_token_without_crosstalk() -> None:
    broadcaster = IpcEventBroadcaster()
    w_a = _make_writer()
    w_b = _make_writer()

    broadcaster.bind_session("sess-a", "alice")
    broadcaster.bind_session("sess-b", "bob")
    broadcaster.bind_run("run-a", "sess-a", user_id="alice")
    broadcaster.subscribe(w_a, topics=["llm.*", "run.*"], scope="session:sess-a")
    broadcaster.subscribe(w_b, topics=["llm.*", "run.*"], scope="session:sess-b")

    # sess-b 仅通过 RunStartedEvent.session_id 播种，验证双保险路径同样有效
    await broadcaster.handle(
        RunStartedEvent(run_id="run-b", goal="hi b", ts="2026-01-01T00:00:00Z", session_id="sess-b")
    )
    await broadcaster.handle(LlmTokenEvent(run_id="run-a", token="A1", ts="2026-01-01T00:00:01Z"))
    await broadcaster.handle(LlmTokenEvent(run_id="run-b", token="B1", ts="2026-01-01T00:00:02Z"))

    events_a = _sent_events(w_a)
    events_b = _sent_events(w_b)
    assert [e["token"] for e in events_a if e["type"] == "llm.token"] == ["A1"]
    assert [e["token"] for e in events_b if e["type"] == "llm.token"] == ["B1"]


# 功能：验证两层嵌套子代理事件自动递归继承父 session 与 user 归属，不泄露给其他租户
# 设计：依次发布 root → child1 → child2 的 subagent.started 与 llm.token，断言仅 alice 的 session/user 订阅者收到
async def test_nested_subagents_inherit_session_and_user_scope() -> None:
    broadcaster = IpcEventBroadcaster()
    w_alice_sess = _make_writer()
    w_alice_user = _make_writer()
    w_bob_user = _make_writer()

    broadcaster.bind_run("run-root", "sess-a", user_id="alice")
    broadcaster.subscribe(w_alice_sess, topics=["*"], scope="session:sess-a")
    broadcaster.subscribe(w_alice_user, topics=["*"], scope="user:alice")
    broadcaster.subscribe(w_bob_user, topics=["*"], scope="user:bob")

    await broadcaster.handle(
        SubagentStartedEvent(
            run_id="run-child-1",
            parent_run_id="run-root",
            description="lvl1",
            ts="2026-01-01T00:00:00Z",
        )
    )
    await broadcaster.handle(
        SubagentStartedEvent(
            run_id="run-child-2",
            parent_run_id="run-child-1",
            description="lvl2",
            ts="2026-01-01T00:00:01Z",
        )
    )
    await broadcaster.handle(
        LlmTokenEvent(run_id="run-child-2", token="deep-token", ts="2026-01-01T00:00:02Z")
    )

    assert any(e.get("token") == "deep-token" for e in _sent_events(w_alice_sess))
    assert any(e.get("token") == "deep-token" for e in _sent_events(w_alice_user))
    assert _sent_events(w_bob_user) == []


# 功能：验证已完成 run 映射按 TTL 与容量上限自动回收，避免守护进程长跑内存泄漏
# 设计：设置 run_ttl_s=0 与 max_finished_runs=2，发布 run.finished 后断言映射被即时回收
async def test_finished_runs_evicted_by_ttl() -> None:
    broadcaster = IpcEventBroadcaster(run_ttl_s=0.0, max_finished_runs=2)
    broadcaster.bind_run("run-1", "sess-1", user_id="alice")
    assert broadcaster.resolve_session_id("run-1") == "sess-1"

    await broadcaster.handle(
        RunFinishedEvent(
            run_id="run-1",
            status="success",
            steps=1,
            ts="2026-01-01T00:00:01Z",
        )
    )
    assert broadcaster.resolve_session_id("run-1") is None

    # subagent.finished 同样触发清理
    broadcaster.bind_run("run-sub", "sess-1", user_id="alice")
    await broadcaster.handle(
        SubagentFinishedEvent(
            run_id="run-sub",
            parent_run_id="run-1",
            status="success",
            ts="2026-01-01T00:00:02Z",
        )
    )
    assert broadcaster.resolve_session_id("run-sub") is None


# 功能：验证 _authorize_subscribe 对 global、user:、session:、run: 及 replay_from_run 全面校验归属
# 设计：构造 CoreApp 与双用户会话，逐项断言普通用户越权全部抛 FORBIDDEN、本人与 admin 合法放行、非法前缀抛 INVALID_PARAMS
async def test_authorize_subscribe_enforces_ownership(tmp_path: Path) -> None:
    app = CoreApp()
    app._broadcaster = IpcEventBroadcaster()
    store = SessionStore(tmp_path / "sessions")
    app._sessions = SessionManager(
        store,
        runner_factory=MagicMock(),
        bus=app._bus,
        broadcaster=app._broadcaster,
    )

    s_alice = await app._sessions.create("chat", title="a", user_id="alice")
    s_bob = await app._sessions.create("chat", title="b", user_id="bob")
    s_alice.run_ids.append("run-alice")
    s_bob.run_ids.append("run-bob")
    app._broadcaster.bind_run("run-alice", s_alice.id, user_id="alice")
    app._broadcaster.bind_run("run-bob", s_bob.id, user_id="bob")

    # 普通用户禁止 global、他人 user/session/run 及他人 replay_from_run
    for scope, replay in [
        ("global", None),
        ("user:bob", None),
        (f"session:{s_bob.id}", None),
        ("run:run-bob", None),
        (f"session:{s_alice.id}", "run-bob"),
    ]:
        with pytest.raises(HandlerError) as exc:
            app._authorize_subscribe("alice", False, scope, replay)
        assert exc.value.code == FORBIDDEN, (scope, replay)

    # 非法 scope 前缀报 INVALID_PARAMS
    with pytest.raises(HandlerError) as exc_bad:
        app._authorize_subscribe("alice", False, "tenant:foo", None)
    assert exc_bad.value.code == INVALID_PARAMS

    # 本人资源全部合法放行
    app._authorize_subscribe("alice", False, "user:alice", None)
    app._authorize_subscribe("alice", False, f"session:{s_alice.id}", "run-alice")
    app._authorize_subscribe("alice", False, "run:run-alice", None)

    # 管理员允许 global 和跨租户排查
    app._authorize_subscribe("root", True, "global", "run-bob")
    app._authorize_subscribe("root", True, f"session:{s_bob.id}", None)


# 功能：端到端验证两个已认证 TCP 客户端同时订阅各自会话，事件与权限弹窗 0 串台且越权订阅被拦截
# 设计：组装真实 SocketServer + CoreApp handler，Alice/Bob 登录后分别创建会话并订阅，向总线发布双方事件与权限请求，断言严格隔离
async def test_dual_authenticated_clients_end_to_end_isolation(tmp_path: Path) -> None:
    tk_alice = generate_token()
    tk_bob = generate_token()
    users_file = tmp_path / "users.toml"
    users_file.write_text(
        "\n".join(
            [
                "[[users]]",
                'id = "alice"',
                'role = "user"',
                f'token_hash = "{hash_token(tk_alice)}"',
                "",
                "[[users]]",
                'id = "bob"',
                'role = "user"',
                f'token_hash = "{hash_token(tk_bob)}"',
                "",
            ]
        ),
        encoding="utf-8",
    )

    app = CoreApp()
    app._auth_manager = AuthManager.from_toml(users_file)
    app._broadcaster = IpcEventBroadcaster()
    app._bus.subscribe(app._broadcaster.handle)
    app._sessions = SessionManager(
        SessionStore(tmp_path / "sessions"),
        runner_factory=MagicMock(),
        bus=app._bus,
        broadcaster=app._broadcaster,
    )

    port = _free_port()
    server = SocketServer("127.0.0.1", port, app._broadcaster, auth_enabled=True)
    app._server = server
    server.register("auth.login", app._auth_login_handler)
    server.register("session.create", app._session_create_handler)
    server.register("event.subscribe", app._subscribe_handler)
    await server.start()

    c_alice = SocketClient("127.0.0.1", port)
    c_bob = SocketClient("127.0.0.1", port)
    await c_alice.connect()
    await c_bob.connect()
    t_a = asyncio.create_task(c_alice.run_event_loop())
    t_b = asyncio.create_task(c_bob.run_event_loop())

    alice_events: list[dict[str, Any]] = []
    bob_events: list[dict[str, Any]] = []

    async def _on_a(ev: dict[str, Any]) -> None:
        alice_events.append(ev)

    async def _on_b(ev: dict[str, Any]) -> None:
        bob_events.append(ev)

    c_alice.on_event(_on_a)
    c_bob.on_event(_on_b)

    try:
        await c_alice.send_command("auth.login", {"token": tk_alice})
        await c_bob.send_command("auth.login", {"token": tk_bob})

        sa = (await c_alice.send_command("session.create", {"mode": "chat"}))["session_id"]
        sb = (await c_bob.send_command("session.create", {"mode": "chat"}))["session_id"]

        # Bob 试图订阅 Alice 的会话必须被 FORBIDDEN 拦截
        with pytest.raises(IpcError) as exc_cross:
            await c_bob.send_command("event.subscribe", {"topics": ["*"], "scope": f"session:{sa}"})
        assert exc_cross.value.code == FORBIDDEN

        await c_alice.send_command("event.subscribe", {"topics": ["*"], "scope": f"session:{sa}"})
        await c_bob.send_command("event.subscribe", {"topics": ["*"], "scope": f"session:{sb}"})

        app._broadcaster.bind_run("run-a", sa, user_id="alice")
        app._broadcaster.bind_run("run-b", sb, user_id="bob")

        await app._bus.publish(LlmTokenEvent(run_id="run-a", token="secret-for-alice", ts="t1"))
        await app._bus.publish(
            PermissionRequestedEvent(
                run_id="run-a",
                tool_use_id="tu-a",
                tool_name="bash",
                params={"command": "ls"},
                param_preview="ls",
                session_id=sa,
                ts="t2",
            )
        )
        await app._bus.publish(LlmTokenEvent(run_id="run-b", token="secret-for-bob", ts="t3"))

        await asyncio.sleep(0.1)

        assert any(e.get("token") == "secret-for-alice" for e in alice_events)
        assert any(e.get("type") == "permission.requested" for e in alice_events)
        assert not any(e.get("token") == "secret-for-bob" for e in alice_events)

        assert any(e.get("token") == "secret-for-bob" for e in bob_events)
        assert not any(e.get("token") == "secret-for-alice" for e in bob_events)
        assert not any(e.get("type") == "permission.requested" for e in bob_events)
    finally:
        t_a.cancel()
        t_b.cancel()
        await c_alice.close()
        await c_bob.close()
        await server.stop()
