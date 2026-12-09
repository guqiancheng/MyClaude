from __future__ import annotations

import asyncio
import json
import uuid
from collections.abc import Callable
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any

from my_claude.core.bus.envelope import FORBIDDEN, HandlerError
from my_claude.core.bus.events import (
    RunFinishedEvent,
    SessionClosedEvent,
    SessionCreatedEvent,
    SessionMessageReceivedEvent,
    SessionResumedEvent,
    SessionWaitingForInputEvent,
    SkillInvokedEvent,
)
from my_claude.core.events.bus import EventBus
from my_claude.core.runs import new_run_id
from my_claude.core.session.model import Session, SessionMode
from my_claude.core.session.store import SessionStore, TenantSessionStore
from my_claude.core.skills.loader import SkillLoader

if TYPE_CHECKING:
    from my_claude.core.llm.base import LLMProvider
    from my_claude.core.runner import AgentRunner
    from my_claude.core.transport.ipc_broadcaster import IpcEventBroadcaster

SESSION_NOT_FOUND = -32010
SESSION_CLOSED = -32011
SESSION_BUSY = -32012


# 返回当前 UTC 时间的 ISO 8601 字符串
def _now() -> str:
    return datetime.now(UTC).isoformat()


class SessionManager:
    # 初始化会话管理器，兼容单机 SessionStore 与多租户 TenantSessionStore
    def __init__(
        self,
        store: SessionStore | TenantSessionStore,
        runner_factory: Callable[[], AgentRunner],
        bus: EventBus,
        provider: LLMProvider | None = None,
        *,
        broadcaster: IpcEventBroadcaster | None = None,
    ) -> None:
        self._store = store
        self._runner_factory = runner_factory
        self._bus = bus
        self._provider = provider
        self._broadcaster = broadcaster
        self._sessions: dict[str, Session] = {}
        self._locks: dict[str, asyncio.Lock] = {}
        self._skill_loader = SkillLoader()

    # 获取指定用户用于新建会话的 SessionStore
    def _store_for_user(self, user_id: str) -> SessionStore:
        if isinstance(self._store, TenantSessionStore):
            return self._store.for_user(user_id)
        return self._store

    # 获取存放指定 session 的 SessionStore
    def _store_for_session(self, session: Session) -> SessionStore:
        if isinstance(self._store, TenantSessionStore):
            found = self._store.store_for_session(session.id)
            if found is not None:
                return found
            return self._store.for_user(session.user_id)
        return self._store

    # 创建新 session 并写入 meta.json，同时登记租户索引与广播路由
    async def create(
        self,
        mode: SessionMode,
        title: str = "",
        *,
        user_id: str = "local",
        cwd: str | None = None,
    ) -> Session:
        sid = f"sess-{uuid.uuid4().hex[:12]}"
        ts = _now()
        session = Session(
            id=sid,
            mode=mode,
            status="active",
            title=title,
            created_at=ts,
            updated_at=ts,
            run_ids=[],
            user_id=user_id,
            cwd=cwd,
        )
        self._sessions[sid] = session
        self._locks[sid] = asyncio.Lock()
        user_store = self._store_for_user(user_id)
        user_store.write_meta(session)
        if isinstance(self._store, TenantSessionStore):
            self._store.register(sid, user_id)
        if self._broadcaster is not None:
            self._broadcaster.bind_session(sid, user_id)
        await self._bus.publish(SessionCreatedEvent(session_id=sid, mode=mode, ts=ts))
        return session

    # 根据 session_id 查询归属 user_id（内存未命中时从磁盘懒加载，不存在返回 None）
    def get_session_owner(self, sid: str) -> str | None:
        try:
            session = self._load_session(sid)
        except HandlerError:
            return None
        return session.user_id

    # 根据 run_id 查询所属 session 及其归属 user_id（覆盖内存与磁盘持久化会话）
    def find_run_owner(self, run_id: str) -> tuple[str, str] | None:
        for sid, session in self._sessions.items():
            if run_id in session.run_ids:
                return sid, session.user_id
        all_sessions = (
            self._store.list_sessions(user_id=None)
            if isinstance(self._store, TenantSessionStore)
            else self._store.list_metas()
        )
        for session in all_sessions:
            if run_id in session.run_ids:
                return session.id, session.user_id
        return None

    # 列出当前调用方可见的会话分页列表（admin 可看全量，普通用户仅看本人）
    async def list_sessions(
        self,
        *,
        caller_id: str = "local",
        is_admin: bool = False,
        limit: int = 20,
        offset: int = 0,
    ) -> tuple[list[Session], int]:
        if isinstance(self._store, TenantSessionStore):
            sessions = self._store.list_sessions(user_id=None if is_admin else caller_id)
        else:
            all_metas = self._store.list_metas()
            sessions = (
                all_metas
                if is_admin
                else [s for s in all_metas if s.user_id == caller_id]
            )
        total = len(sessions)
        return sessions[offset : offset + limit], total

    # 处理用户消息，校验归属权后追加 thread 并启动一次 agent run
    async def send_message(
        self,
        sid: str,
        content: str,
        *,
        run_id: str | None = None,
        caller_id: str = "local",
        is_admin: bool = True,
    ) -> str:
        session = self._get_session(sid, caller_id=caller_id, is_admin=is_admin)
        lock = self._locks[sid]
        if lock.locked():
            raise HandlerError(SESSION_BUSY, "session busy")

        async with lock:
            if session.status == "closed":
                raise HandlerError(SESSION_CLOSED, "session already closed")

            if session.status == "waiting_for_input":
                await self._bus.publish(SessionResumedEvent(session_id=sid, ts=_now()))

            session_store = self._store_for_session(session)
            session_store.append_message(sid, "user", content)
            await self._bus.publish(
                SessionMessageReceivedEvent(session_id=sid, content=content, ts=_now())
            )

            if not session.title:
                session.title = content[:40]

            run_id = run_id or new_run_id()
            session.status = "active"
            session.run_ids.append(run_id)
            session.updated_at = _now()
            session_store.write_meta(session)
            if self._broadcaster is not None:
                self._broadcaster.bind_run(run_id, sid, user_id=session.user_id)

            # Skill 解析：检测 "/" 前缀，展开为系统提示覆盖和工具白名单
            goal = content
            system_prompt_override: str | None = None
            tool_whitelist: list[str] | None = None
            if content.startswith("/"):
                parts = content[1:].split(None, 1)
                skill_name = parts[0]
                arguments = parts[1] if len(parts) > 1 else ""
                skill = self._skill_loader.resolve(skill_name)
                if skill is not None:
                    goal = self._skill_loader.render_prompt(skill, arguments)
                    system_prompt_override = skill.system_prompt_template
                    tool_whitelist = skill.allowed_tools or None
                    await self._bus.publish(
                        SkillInvokedEvent(
                            skill_name=skill_name,
                            arguments=arguments,
                            run_id=run_id,
                            ts=_now(),
                        )
                    )

            runner = self._runner_factory()
            await runner.run_and_capture(
                goal,
                run_id=run_id,
                session=session,
                store=session_store,
                system_prompt_override=system_prompt_override,
                tool_whitelist=tool_whitelist,
            )

            session.updated_at = _now()
            if session.mode == "one_shot":
                session.status = "closed"
                await self._bus.publish(SessionClosedEvent(session_id=sid, ts=session.updated_at))
            else:
                session.status = "waiting_for_input"
                await self._bus.publish(
                    SessionWaitingForInputEvent(
                        session_id=sid,
                        last_run_id=run_id,
                        ts=session.updated_at,
                    )
                )
            session_store.write_meta(session)
            return run_id

    # 关闭指定 session 并更新 meta.json（校验归属权）
    async def close(
        self,
        sid: str,
        *,
        caller_id: str = "local",
        is_admin: bool = True,
    ) -> None:
        session = self._get_session(sid, caller_id=caller_id, is_admin=is_admin)
        lock = self._locks[sid]
        if lock.locked():
            raise HandlerError(SESSION_BUSY, "session busy")
        async with lock:
            session.status = "closed"
            session.updated_at = _now()
            self._store_for_session(session).write_meta(session)
            await self._bus.publish(SessionClosedEvent(session_id=sid, ts=session.updated_at))
            if self._broadcaster is not None:
                self._broadcaster.unbind_session(sid)

    # 手动压缩指定 session 的 thread，将摘要持久化写入 thread.jsonl（校验归属权）
    async def compact(
        self,
        sid: str,
        focus: str = "",
        *,
        caller_id: str = "local",
        is_admin: bool = True,
    ) -> Any:
        session = self._get_session(sid, caller_id=caller_id, is_admin=is_admin)
        lock = self._locks[sid]
        if lock.locked():
            raise HandlerError(SESSION_BUSY, "session busy")
        if self._provider is None:
            raise HandlerError(-32020, "provider not available for compaction")
        async with lock:
            from my_claude.core.bus.commands import SessionCompactResult
            from my_claude.core.compact.compactor import Compactor

            session_store = self._store_for_session(session)
            messages = session_store.read_messages(sid)
            session_dir = session_store.session_dir(sid)
            compactor = Compactor(self._bus, session_dir, sid)
            result = await compactor.compact_messages(messages, self._provider, focus=focus)
            if result is None:
                raise HandlerError(-32021, "compaction failed or not beneficial")
            session_store.write_compacted(
                sid,
                [
                    {"role": "user", "content": result.summary_text},
                    {
                        "role": "assistant",
                        "content": "Understood, I'll continue from this summary.",
                    },
                ],
            )
            return SessionCompactResult(
                summary_tokens=result.summary_tokens,
                saved_tokens=max(0, result.original_token_estimate - result.summary_tokens),
            )

    # 读取指定 session 的完整 thread 历史（校验归属权）
    async def get_history(
        self,
        sid: str,
        *,
        caller_id: str = "local",
        is_admin: bool = True,
    ) -> list[dict[str, Any]]:
        session = self._get_session(sid, caller_id=caller_id, is_admin=is_admin)
        return self._store_for_session(session).read_messages(sid)

    # 仅按 sid 从内存或磁盘加载 session；异常重启遗留的 active 状态自动补记失败事件并回正
    def _load_session(self, sid: str) -> Session:
        session = self._sessions.get(sid)
        if session is not None:
            return session

        session_store: SessionStore | None
        if isinstance(self._store, TenantSessionStore):
            session_store = self._store.store_for_session(sid)
        else:
            session_store = self._store if self._store.exists(sid) else None

        if session_store is None or not session_store.exists(sid):
            raise HandlerError(SESSION_NOT_FOUND, "session not found")

        session = session_store.read_meta(sid)
        if session.status == "active" and session.run_ids:
            # 容器异常退出前正在运行：给最后一次 run 补记 daemon_restarted 失败事件，再回正等待输入
            last_run_id = session.run_ids[-1]
            ev_path = session_store.runs_dir(sid) / last_run_id / "events.jsonl"
            if ev_path.exists():
                recovery_event = RunFinishedEvent(
                    run_id=last_run_id,
                    status="failed",
                    reason="daemon_restarted",
                    steps=0,
                    ts=_now(),
                )
                with ev_path.open("a", encoding="utf-8") as f:
                    f.write(json.dumps(recovery_event.model_dump(), ensure_ascii=False) + "\n")
            session.status = "waiting_for_input"
            session.updated_at = _now()
            session_store.write_meta(session)

        self._sessions[sid] = session
        self._locks[sid] = asyncio.Lock()
        if self._broadcaster is not None:
            self._broadcaster.bind_session(sid, session.user_id)
        return session

    # 加载 session 并校验调用方归属权（普通用户访问他人会话抛 FORBIDDEN）
    def _get_session(self, sid: str, *, caller_id: str, is_admin: bool) -> Session:
        session = self._load_session(sid)
        if not is_admin and session.user_id != caller_id:
            raise HandlerError(FORBIDDEN, "access denied to session")
        return session
