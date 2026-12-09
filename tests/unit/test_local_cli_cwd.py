from __future__ import annotations

import asyncio
import json
import os
import socket
import time
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from my_claude.cli.commands.core import ensure_local_core_running
from my_claude.core.app import CoreApp
from my_claude.core.auth import AuthManager, generate_token, hash_token
from my_claude.core.bus.commands import AgentRunCommand, SessionCreateCommand
from my_claude.core.bus.envelope import FORBIDDEN
from my_claude.core.config import MyClaudeConfig
from my_claude.core.runner import AgentRunner
from my_claude.core.session.manager import SessionManager
from my_claude.core.session.model import Session
from my_claude.core.session.store import TenantSessionStore
from my_claude.core.tools.builtin.read_file import ReadFileTool
from my_claude.core.tools.sandbox import build_sanitized_env, resolve_in_workspace
from my_claude.core.transport.ipc_broadcaster import IpcEventBroadcaster
from my_claude.core.transport.socket_client import SocketClient
from my_claude.core.transport.socket_server import SocketServer


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


# 功能：验证 resolve_in_workspace 默认拒绝绝对路径，开启 allow_absolute_inside 后仅放行项目根内绝对路径
# 设计：分别测试根内文件绝对路径、项目外路径与 .. 穿越在两种模式下的行为
def test_resolve_in_workspace_allow_absolute_inside(tmp_path: Path) -> None:
    proj = tmp_path / "proj"
    outside = tmp_path / "outside.txt"
    inside = proj / "src" / "main.py"
    inside.parent.mkdir(parents=True)
    inside.write_text("print('ok')", encoding="utf-8")
    outside.write_text("secret", encoding="utf-8")

    # 多租户默认模式下严格拒绝任何绝对路径
    with pytest.raises(PermissionError):
        resolve_in_workspace(proj, str(inside.resolve()), allow_absolute_inside=False)

    # 本地单机模式下允许根内绝对路径，但依然拒绝根外路径
    resolved = resolve_in_workspace(proj, str(inside.resolve()), allow_absolute_inside=True)
    assert resolved == inside.resolve()

    with pytest.raises(PermissionError):
        resolve_in_workspace(proj, str(outside.resolve()), allow_absolute_inside=True)


# 功能：验证 build_sanitized_env 在 preserve_user_home=True 时保留家目录变量但仍剥离高敏密钥
# 设计：注入真实 HOME/USERPROFILE 与敏感 API Key/MYCLAUDE_TOKEN，断言输出包含家目录且绝不含密钥
def test_build_sanitized_env_preserve_user_home_strips_secrets(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-ant-should-be-stripped")
    monkeypatch.setenv("MYCLAUDE_TOKEN", "myclaude_tk_should-be-stripped")
    home_val = str(tmp_path / "real_home")
    if os.name == "nt":
        monkeypatch.setenv("USERPROFILE", home_val)
    else:
        monkeypatch.setenv("HOME", home_val)

    env_local = build_sanitized_env(tmp_path / "ws", preserve_user_home=True)
    assert "ANTHROPIC_API_KEY" not in env_local
    assert "MYCLAUDE_TOKEN" not in env_local
    if os.name == "nt":
        assert env_local.get("USERPROFILE") == home_val
    else:
        assert env_local.get("HOME") == home_val

    env_mt = build_sanitized_env(tmp_path / "ws", preserve_user_home=False)
    expected_ws = str((tmp_path / "ws").resolve())
    assert env_mt.get("HOME") == expected_ws


# 功能：验证老格式 meta.json（无 cwd 字段）向后兼容，且单机模式下不同 cwd 会话隔离并加载各自 context.md
# 设计：创建 proj_a 与 proj_b 两个目录（各含不同 .myclaude/context.md），通过 AgentRunner 分别执行验证工作区、绝对路径读写与上下文隔离
async def test_session_model_compat_and_per_session_cwd_runner(tmp_path: Path) -> None:
    legacy = Session.from_dict(
        {
            "id": "sess-legacy",
            "mode": "chat",
            "status": "waiting_for_input",
            "title": "",
            "created_at": "2026-01-01T00:00:00Z",
            "updated_at": "2026-01-01T00:00:00Z",
            "run_ids": [],
        }
    )
    assert legacy.cwd is None
    assert legacy.user_id == "local"

    proj_a = tmp_path / "proj_a"
    proj_b = tmp_path / "proj_b"
    (proj_a / ".myclaude").mkdir(parents=True)
    (proj_b / ".myclaude").mkdir(parents=True)
    (proj_a / ".myclaude" / "context.md").write_text("PROJECT_CTX_A", encoding="utf-8")
    (proj_b / ".myclaude" / "context.md").write_text("PROJECT_CTX_B", encoding="utf-8")
    (proj_a / "a.txt").write_text("from-a", encoding="utf-8")
    (proj_b / "b.txt").write_text("from-b", encoding="utf-8")

    seen_contexts: list[str] = []

    class _MockProvider:
        async def chat(
            self,
            messages: list[dict[str, object]],
            tool_schemas: list[dict[str, object]],
            bus: object,
            run_id: str,
            *,
            step: int = 0,
            system: str | None = None,
        ) -> Any:
            from my_claude.core.llm.types import LlmResponse, UsageStats

            seen_contexts.append(system or "")
            return LlmResponse(
                text="done",
                tool_calls=[],
                stop_reason="end_turn",
                usage=UsageStats(input_tokens=1, output_tokens=1),
            )

    cfg = MyClaudeConfig()
    cfg.data_dir = str(tmp_path / "data")
    cfg.auth.enabled = False
    store = TenantSessionStore(Path(cfg.data_dir), multi_tenant=False)

    runner_a = AgentRunner(cfg, provider=_MockProvider(), runs_dir=tmp_path / "runs")
    sess_a = Session(
        id="sess-a",
        mode="chat",
        status="active",
        title="A",
        created_at="2026-01-01T00:00:00Z",
        updated_at="2026-01-01T00:00:00Z",
        cwd=str(proj_a.resolve()),
    )
    store.for_user("local").write_meta(sess_a)
    out_a = await runner_a.run_and_capture("hi", session=sess_a, store=store.for_user("local"))
    assert out_a.status == "success"
    assert "PROJECT_CTX_A" in seen_contexts[-1]

    runner_b = AgentRunner(cfg, provider=_MockProvider(), runs_dir=tmp_path / "runs")
    sess_b = Session(
        id="sess-b",
        mode="chat",
        status="active",
        title="B",
        created_at="2026-01-01T00:00:00Z",
        updated_at="2026-01-01T00:00:00Z",
        cwd=str(proj_b.resolve()),
    )
    store.for_user("local").write_meta(sess_b)
    out_b = await runner_b.run_and_capture("hi", session=sess_b, store=store.for_user("local"))
    assert out_b.status == "success"
    assert "PROJECT_CTX_B" in seen_contexts[-1]

    # 验证单机 cwd 工具放行根内绝对路径并拦截跨项目路径
    rf = ReadFileTool(workspace_root=proj_a.resolve(), allow_absolute_inside=True)
    res_ok = await rf.invoke({"path": str((proj_a / "a.txt").resolve())})
    assert res_ok.content == "from-a"
    with pytest.raises(PermissionError):
        await rf.invoke({"path": str((proj_b / "b.txt").resolve())})

    # 若历史会话绑定的 cwd 已被删除，runner 必须返回明确失败且绝不悄悄创建空目录
    deleted_dir = tmp_path / "deleted_proj"
    sess_gone = Session(
        id="sess-gone",
        mode="chat",
        status="active",
        title="Gone",
        created_at="2026-01-01T00:00:00Z",
        updated_at="2026-01-01T00:00:00Z",
        cwd=str(deleted_dir),
    )
    store.for_user("local").write_meta(sess_gone)
    out_gone = await runner_a.run_and_capture("hi", session=sess_gone, store=store.for_user("local"))
    assert out_gone.status == "failed"
    assert "workspace directory not found" in (out_gone.reason or "")
    assert not deleted_dir.exists()


# 功能：验证多租户模式下 session.create 与 agent.run 传入的 cwd 被彻底丢弃且不写入 meta.json
# 设计：启动开启 auth 的真实 CoreApp + SocketServer，客户端在 session.create 与 agent.run 中传恶意 cwd，断言 meta.json 中 cwd 为 None
async def test_multitenant_ignores_client_cwd_and_never_persists_to_meta(tmp_path: Path) -> None:
    tk_alice = generate_token()
    users_file = tmp_path / "users.toml"
    users_file.write_text(
        f'[[users]]\nid = "alice"\nrole = "user"\ntoken_hash = "{hash_token(tk_alice)}"\n',
        encoding="utf-8",
    )

    cfg = MyClaudeConfig()
    cfg.data_dir = str(tmp_path / "data")
    cfg.workspaces_dir = str(tmp_path / "workspaces")
    cfg.auth.enabled = True

    core = CoreApp()
    core._config = cfg
    core._auth_manager = AuthManager.from_toml(users_file)
    core._broadcaster = IpcEventBroadcaster()
    core._bus.subscribe(core._broadcaster.handle)
    store = TenantSessionStore(Path(cfg.data_dir), multi_tenant=True)
    core._tenant_store = store

    mock_runner = MagicMock()
    mock_runner.run_and_capture = AsyncMock(return_value=SimpleNamespace(status="success"))
    core._sessions = SessionManager(
        store,
        runner_factory=lambda: mock_runner,
        bus=core._bus,
        broadcaster=core._broadcaster,
    )

    port = _free_port()
    server = SocketServer("127.0.0.1", port, core._broadcaster, auth_enabled=True)
    core._server = server
    server.register("core.ping", core._ping_handler)
    server.register("auth.login", core._auth_login_handler)
    server.register("session.create", core._session_create_handler)
    server.register("agent.run", core._agent_run_handler)
    await server.start()

    client = SocketClient("127.0.0.1", port)
    await client.connect()
    loop_task = asyncio.create_task(client.run_event_loop())
    try:
        await client.send_command("auth.login", {"token": tk_alice})
        evil_dir = tmp_path / "host_secret_dir"
        evil_dir.mkdir()
        res = await client.send_command(
            "session.create",
            {"mode": "chat", "cwd": str(evil_dir.resolve())},
        )
        sid = res["session_id"]
        meta_path = store.for_user("alice").session_dir(sid) / "meta.json"
        meta_data = json.loads(meta_path.read_text(encoding="utf-8"))
        assert meta_data.get("cwd") is None

        run_res = await client.send_command(
            "agent.run",
            {"goal": "hello", "cwd": str(evil_dir.resolve())},
        )
        assert run_res["run_id"]
        # 确认新建的 one_shot 会话同样不记录 cwd
        for sess in store.for_user("alice").list_metas():
            assert sess.cwd is None
    finally:
        loop_task.cancel()
        await client.close()
        await server.stop()


# 功能：验证单机本地回环模式下 CoreApp 接受并持久化规范化 cwd，非回环连接传 cwd 返回 FORBIDDEN
# 设计：先通过真实 127.0.0.1 SocketClient 传 cwd 成功创建会话；再模拟非回环 peername 断言抛出 FORBIDDEN
async def test_single_tenant_loopback_accepts_cwd_and_non_loopback_forbidden(tmp_path: Path) -> None:
    proj = tmp_path / "local_proj"
    proj.mkdir()

    cfg = MyClaudeConfig()
    cfg.data_dir = str(tmp_path / "data")
    cfg.auth.enabled = False

    core = CoreApp()
    core._config = cfg
    core._broadcaster = IpcEventBroadcaster()
    core._bus.subscribe(core._broadcaster.handle)
    store = TenantSessionStore(Path(cfg.data_dir), multi_tenant=False)
    core._tenant_store = store
    core._sessions = SessionManager(
        store,
        runner_factory=MagicMock(),
        bus=core._bus,
        broadcaster=core._broadcaster,
    )

    port = _free_port()
    server = SocketServer("127.0.0.1", port, core._broadcaster, auth_enabled=False)
    core._server = server
    server.register("session.create", core._session_create_handler)
    await server.start()

    client = SocketClient("127.0.0.1", port)
    await client.connect()
    loop_task = asyncio.create_task(client.run_event_loop())
    try:
        res = await client.send_command(
            "session.create",
            {"mode": "chat", "cwd": str(proj)},
        )
        sid = res["session_id"]
        meta_data = json.loads(
            (store.for_user("local").session_dir(sid) / "meta.json").read_text(encoding="utf-8")
        )
        assert meta_data["cwd"] == str(proj.resolve())
    finally:
        loop_task.cancel()
        await client.close()
        await server.stop()

    # 非回环对端即使在 auth.enabled=False 下也不允许指定任意宿主目录
    from my_claude.core.bus.envelope import HandlerError

    fake_writer = MagicMock()
    fake_writer.get_extra_info.return_value = ("192.168.1.99", 55555)
    with patch("my_claude.core.app.get_connection_writer", return_value=fake_writer):
        with pytest.raises(HandlerError) as exc_info:
            core._resolve_local_cwd(str(proj.resolve()))
        assert exc_info.value.code == FORBIDDEN


# 功能：验证协议命令模型支持可选 cwd 字段，且 ensure_local_core_running 遵守远程拦截、环境变量禁用与早退日志回显
# 设计：测试 Command 模型字段与 ensure_local_core_running 在远程 host、MYCLAUDE_NO_AUTOSTART 及子进程早退时的返回语义
def test_autostart_guards_and_early_exit_diagnostics(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    assert SessionCreateCommand(mode="chat", cwd="/tmp/a").cwd == "/tmp/a"
    assert AgentRunCommand(goal="hi", cwd="/tmp/a").cwd == "/tmp/a"

    cfg = MyClaudeConfig()
    cfg.data_dir = str(tmp_path / "data")
    cfg.port = _free_port()

    # 1. 远程 host 绝不拉起本机进程
    cfg.host = "192.168.10.20"
    ok_remote, err_remote = ensure_local_core_running(cfg, timeout=1.0)
    assert not ok_remote
    assert "remote host" in err_remote

    # 2. MYCLAUDE_NO_AUTOSTART=1 禁用自动拉起
    cfg.host = "127.0.0.1"
    monkeypatch.setenv("MYCLAUDE_NO_AUTOSTART", "1")
    ok_disabled, err_disabled = ensure_local_core_running(cfg, timeout=1.0)
    assert not ok_disabled
    assert "MYCLAUDE_NO_AUTOSTART" in err_disabled
    monkeypatch.delenv("MYCLAUDE_NO_AUTOSTART", raising=False)

    # 3. 子进程早退时应附上 autostart.log 尾部诊断信息
    log_path = Path(cfg.data_dir) / "logs" / "autostart.log"
    log_path.parent.mkdir(parents=True, exist_ok=True)
    log_path.write_text("boom: test early exit\n", encoding="utf-8")

    fake_proc = MagicMock()
    fake_proc.poll.return_value = 2
    fake_proc.pid = 99999

    with patch("my_claude.cli.commands.core._spawn_core", return_value=(fake_proc, log_path)):
        ok_fail, err_fail = ensure_local_core_running(cfg, timeout=2.0)
    assert not ok_fail
    assert "exited early with code 2" in err_fail
    assert "boom: test early exit" in err_fail

    # 4. 已持有未过期锁文件且 core 最终响应 ping 时不会重复 spawn
    lock_path = Path(cfg.data_dir) / "myclaude-core.autostart.lock"
    lock_path.write_text("other-pid", encoding="utf-8")
    os.utime(lock_path, (time.time(), time.time()))
    calls = 0

    async def _fake_ping(_c: MyClaudeConfig, timeout: float = 1.5) -> dict[str, Any] | None:
        nonlocal calls
        calls += 1
        return None if calls == 1 else {"protocol_version": "1.1", "server_version": "0.0.1"}

    with (
        patch("my_claude.cli.commands.core._core_ping", side_effect=_fake_ping),
        patch("my_claude.cli.commands.core._spawn_core") as spy_spawn,
    ):
        ok_wait, _ = ensure_local_core_running(cfg, timeout=2.0)
    assert ok_wait
    spy_spawn.assert_not_called()
