from __future__ import annotations

import asyncio
import json
from pathlib import Path
from typing import Any

import pytest

from my_claude.core.bus.envelope import FORBIDDEN, HandlerError
from my_claude.core.events.bus import EventBus
from my_claude.core.permissions.manager import PermissionManager
from my_claude.core.runner import RunOutcome
from my_claude.core.session.manager import SessionManager
from my_claude.core.session.model import Session
from my_claude.core.session.store import SessionStore, TenantSessionStore, migrate_legacy_data
from my_claude.core.transport.ipc_broadcaster import IpcEventBroadcaster


class _FakeRunner:
    # 模拟 AgentRunner，将 assistant 回复写入当前 session 对应的 store
    async def run_and_capture(
        self,
        goal: str,
        *,
        run_id: str | None = None,
        session: Session | None = None,
        store: SessionStore | None = None,
        system_prompt_override: str | None = None,
        tool_whitelist: list[str] | None = None,
    ) -> RunOutcome:
        assert run_id is not None and session is not None and store is not None
        store.append_messages(
            session.id,
            [{"role": "assistant", "content": [{"type": "text", "text": f"echo:{goal}"}]}],
            run_id,
        )
        return RunOutcome(status="success", result=f"echo:{goal}", reason=None)


# 功能：验证多租户会话按用户目录物理隔离、支持分页列举，且普通用户无法越权读写/关闭他人会话
# 设计：在 TenantSessionStore(multi_tenant=True) 下创建 alice/bob 会话，分别断言目录路径、列表隔离与跨用户 FORBIDDEN
async def test_tenant_session_isolation_and_ownership(tmp_path: Path) -> None:
    store = TenantSessionStore(tmp_path, multi_tenant=True)
    mgr = SessionManager(
        store,
        lambda: _FakeRunner(),  # type: ignore[arg-type,return-value]
        EventBus(),
        broadcaster=IpcEventBroadcaster(),
    )

    s_alice = await mgr.create("chat", title="alice-chat", user_id="alice")
    s_bob = await mgr.create("chat", title="bob-chat", user_id="bob")

    assert (tmp_path / "users" / "alice" / "sessions" / s_alice.id / "meta.json").exists()
    assert (tmp_path / "users" / "bob" / "sessions" / s_bob.id / "meta.json").exists()

    # Bob 越权操作 Alice 会话全部抛 FORBIDDEN
    with pytest.raises(HandlerError) as exc1:
        await mgr.send_message(s_alice.id, "hijack", caller_id="bob", is_admin=False)
    assert exc1.value.code == FORBIDDEN

    with pytest.raises(HandlerError) as exc2:
        await mgr.get_history(s_alice.id, caller_id="bob", is_admin=False)
    assert exc2.value.code == FORBIDDEN

    with pytest.raises(HandlerError) as exc3:
        await mgr.close(s_alice.id, caller_id="bob", is_admin=False)
    assert exc3.value.code == FORBIDDEN

    # 列表隔离：alice 只看自己，admin 看全部且支持分页
    alice_list, alice_total = await mgr.list_sessions(caller_id="alice", is_admin=False)
    assert alice_total == 1 and [s.id for s in alice_list] == [s_alice.id]

    admin_page, admin_total = await mgr.list_sessions(
        caller_id="root", is_admin=True, limit=1, offset=0
    )
    assert admin_total == 2 and len(admin_page) == 1


# 功能：验证容器重启后重建 SessionManager 能从磁盘懒加载恢复历史会话并继续对话
# 设计：第一次会话完成后销毁 mgr1，创建全新的 store2/mgr2，验证 get_history 与再次 send_message 均无缝续接
async def test_session_lazy_recovery_after_restart(tmp_path: Path) -> None:
    store1 = TenantSessionStore(tmp_path, multi_tenant=True)
    mgr1 = SessionManager(
        store1,
        lambda: _FakeRunner(),  # type: ignore[arg-type,return-value]
        EventBus(),
    )
    sess = await mgr1.create("chat", title="persist", user_id="alice")
    await mgr1.send_message(sess.id, "turn1", caller_id="alice", is_admin=False)

    # 模拟容器重启：全新的内存实例
    store2 = TenantSessionStore(tmp_path, multi_tenant=True)
    mgr2 = SessionManager(
        store2,
        lambda: _FakeRunner(),  # type: ignore[arg-type,return-value]
        EventBus(),
        broadcaster=IpcEventBroadcaster(),
    )
    history = await mgr2.get_history(sess.id, caller_id="alice", is_admin=False)
    assert len(history) == 2
    assert history[0]["content"] == "turn1"

    await mgr2.send_message(sess.id, "turn2", caller_id="alice", is_admin=False)
    history2 = await mgr2.get_history(sess.id, caller_id="alice", is_admin=False)
    assert len(history2) == 4


# 功能：验证异常重启时遗留的 active 会话在懒加载时自动补写 daemon_restarted 事件并回正状态
# 设计：直接向磁盘写入 status=active 且带未完结 events.jsonl 的会话，重载后断言状态回正且事件追加成功
async def test_crashed_active_session_repaired_with_audit_event(tmp_path: Path) -> None:
    store = TenantSessionStore(tmp_path, multi_tenant=True)
    alice_store = store.for_user("alice")
    sid = "sess-crashed001"
    run_id = "20261208-120000-deadbe"
    crashed = Session(
        id=sid,
        mode="chat",
        status="active",
        title="mid-flight",
        created_at="2026-12-08T12:00:00Z",
        updated_at="2026-12-08T12:00:01Z",
        run_ids=[run_id],
        user_id="alice",
    )
    alice_store.write_meta(crashed)
    ev_path = alice_store.runs_dir(sid) / run_id / "events.jsonl"
    ev_path.parent.mkdir(parents=True, exist_ok=True)
    ev_path.write_text('{"type":"run.started","run_id":"' + run_id + '"}\n', encoding="utf-8")

    # 重建管理器触发懒加载修复
    store2 = TenantSessionStore(tmp_path, multi_tenant=True)
    mgr = SessionManager(
        store2,
        lambda: _FakeRunner(),  # type: ignore[arg-type,return-value]
        EventBus(),
    )
    await mgr.get_history(sid, caller_id="alice", is_admin=False)

    repaired = alice_store.read_meta(sid)
    assert repaired.status == "waiting_for_input"
    lines = [json.loads(x) for x in ev_path.read_text(encoding="utf-8").splitlines() if x]
    assert lines[-1]["type"] == "run.finished"
    assert lines[-1]["status"] == "failed"
    assert lines[-1]["reason"] == "daemon_restarted"


# 功能：验证老格式 meta.json（缺省 user_id）自动回填 local，且 migrate_legacy_data 幂等迁移不覆盖
# 设计：手工写入不含 user_id 字段的旧 meta.json 与旧 policy.toml，断言兼容读取与二次迁移均安全
def test_legacy_meta_backfill_and_idempotent_migration(tmp_path: Path) -> None:
    old_sid = "sess-legacy001"
    old_dir = tmp_path / "sessions" / old_sid
    old_dir.mkdir(parents=True)
    (old_dir / "meta.json").write_text(
        json.dumps(
            {
                "id": old_sid,
                "mode": "chat",
                "status": "waiting_for_input",
                "title": "old",
                "created_at": "2026-01-01T00:00:00Z",
                "updated_at": "2026-01-01T00:00:00Z",
                "run_ids": [],
            }
        ),
        encoding="utf-8",
    )
    (tmp_path / "policy.toml").write_text('[always]\nbash = "allow"\n', encoding="utf-8")

    # multi_tenant=False 保持遗留路径直读且回填 user_id="local"
    legacy_store = TenantSessionStore(tmp_path, multi_tenant=False)
    listed = legacy_store.list_sessions("local")
    assert len(listed) == 1 and listed[0].user_id == "local"

    # 幂等迁移
    m1 = migrate_legacy_data(tmp_path)
    assert m1 == {"sessions": 1, "policy": 1}
    assert (tmp_path / "users" / "local" / "sessions" / old_sid / "meta.json").exists()
    assert (tmp_path / "users" / "local" / "policy.toml").exists()

    m2 = migrate_legacy_data(tmp_path)
    assert m2 == {"sessions": 0, "policy": 0}


# 功能：验证多租户 PermissionManager 策略按人落盘互不污染，跨用户伪造审批被拒且不破坏原挂起请求
# 设计：Alice 设置 always_allow 后验证 Bob 仍触发 ASK；Bob 尝试替 Alice 审批抛 FORBIDDEN 后 Alice 仍可正常审批；并验证 cancel_all
async def test_per_user_permission_isolation_and_owner_check(tmp_path: Path) -> None:
    mgr = PermissionManager(users_dir=tmp_path / "users", timeout_s=5.0)
    emitted: list[dict[str, Any]] = []

    async def _emit(ev: dict[str, Any]) -> None:
        emitted.append(ev)

    # Alice 挂起审批：Bob 越权 respond 必须报 FORBIDDEN 且不消费 pending，随后 Alice 自己 always_allow
    async def _driver() -> None:
        await asyncio.sleep(0)
        with pytest.raises(HandlerError) as exc:
            mgr.respond("tu-alice-1", "deny_once", caller_id="bob", is_admin=False)
        assert exc.value.code == FORBIDDEN
        mgr.respond("tu-alice-1", "always_allow", caller_id="alice", is_admin=False)

    t = asyncio.create_task(_driver())
    allowed_a, dec_a = await mgr.check_and_wait(
        "tu-alice-1", "bash", {"command": "echo hi"}, "sess-a", _emit, user_id="alice"
    )
    await t
    assert allowed_a is True and dec_a == "always_allow"
    assert (tmp_path / "users" / "alice" / "policy.toml").exists()
    assert not (tmp_path / "users" / "bob" / "policy.toml").exists()

    # Bob 执行同样命令绝不能命中 Alice 的 always_allow；同时验证 cancel_all 立即释放挂起审批
    async def _shutdown_cancel() -> None:
        await asyncio.sleep(0)
        mgr.cancel_all(reason="daemon_shutdown")

    t2 = asyncio.create_task(_shutdown_cancel())
    allowed_b, dec_b = await mgr.check_and_wait(
        "tu-bob-1", "bash", {"command": "echo hi"}, "sess-b", _emit, user_id="bob"
    )
    await t2
    assert allowed_b is False and dec_b == "deny_once"
    assert len(emitted) == 2  # Bob 确实收到了独立的 permission.requested
