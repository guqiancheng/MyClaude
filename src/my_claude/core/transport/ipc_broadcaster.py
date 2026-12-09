from __future__ import annotations

import asyncio
import fnmatch
import logging
import time
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime

from pydantic import BaseModel

from my_claude.core.bus.envelope import EventPushEnvelope
from my_claude.core.trace.record import TraceRecord
from my_claude.core.trace.writer import TraceWriter

logger = logging.getLogger(__name__)

_DEFAULT_RUN_TTL_S = 300.0
_MAX_FINISHED_RUNS = 2000


def _now() -> str:
    return datetime.now(UTC).isoformat()


@dataclass
class _Subscription:
    sub_id: str
    writer: asyncio.StreamWriter
    topics: list[str]
    scope: str


class IpcEventBroadcaster:
    # 初始化事件广播器，维护订阅表以及 run→session→user 路由索引与 TTL 回收参数
    def __init__(
        self,
        trace: TraceWriter | None = None,
        *,
        run_ttl_s: float = _DEFAULT_RUN_TTL_S,
        max_finished_runs: int = _MAX_FINISHED_RUNS,
    ) -> None:
        self._subscriptions: list[_Subscription] = []
        self._trace = trace
        self._run_ttl_s = run_ttl_s
        self._max_finished_runs = max_finished_runs
        self._run_to_session: dict[str, str] = {}
        self._session_to_user: dict[str, str] = {}
        self._run_finished_at: dict[str, float] = {}

    # 登记 session 与归属 user_id 的映射关系
    def bind_session(self, session_id: str, user_id: str) -> None:
        self._session_to_user[session_id] = user_id

    # 登记 run_id 与 session_id 的映射关系（必须在 run 产生任何事件前调用）
    def bind_run(
        self,
        run_id: str,
        session_id: str,
        *,
        user_id: str | None = None,
    ) -> None:
        self._run_to_session[run_id] = session_id
        self._run_finished_at.pop(run_id, None)
        if user_id is not None:
            self._session_to_user[session_id] = user_id

    # 清理已关闭 session 对应的路由索引，防止长跑守护进程内存增长
    def unbind_session(self, session_id: str) -> None:
        self._session_to_user.pop(session_id, None)
        stale_runs = [rid for rid, sid in self._run_to_session.items() if sid == session_id]
        for rid in stale_runs:
            self._run_to_session.pop(rid, None)
            self._run_finished_at.pop(rid, None)

    # 根据 run_id 查询绑定的 session_id
    def resolve_session_id(self, run_id: str | None) -> str | None:
        if not run_id:
            return None
        return self._run_to_session.get(run_id)

    # 根据 run_id 或 session_id 查询归属 user_id
    def resolve_user_id(
        self,
        run_id: str | None = None,
        session_id: str | None = None,
    ) -> str | None:
        sid = session_id or self.resolve_session_id(run_id)
        if not sid:
            return None
        return self._session_to_user.get(sid)

    # 注册一个客户端订阅，返回 subscription_id
    def subscribe(
        self,
        writer: asyncio.StreamWriter,
        topics: list[str],
        scope: str = "global",
    ) -> str:
        sub_id = f"sub-{uuid.uuid4().hex[:8]}"
        sub = _Subscription(sub_id=sub_id, writer=writer, topics=topics, scope=scope)
        self._subscriptions.append(sub)
        return sub_id

    # 移除指定 writer 的所有订阅
    def unsubscribe(self, writer: asyncio.StreamWriter) -> None:
        self._subscriptions = [s for s in self._subscriptions if s.writer is not writer]

    # 返回指定 writer 当前订阅的全部 session_id 集合
    def get_subscribed_sessions(self, writer: asyncio.StreamWriter) -> set[str]:
        return {
            s.scope[8:]
            for s in self._subscriptions
            if s.writer is writer and s.scope.startswith("session:")
        }

    # 判断除 exclude_writer 外是否仍有其他客户端订阅了指定 session
    def has_other_session_subscriber(
        self,
        session_id: str,
        *,
        exclude_writer: asyncio.StreamWriter,
    ) -> bool:
        target = f"session:{session_id}"
        return any(
            s.writer is not exclude_writer and s.scope == target
            for s in self._subscriptions
        )

    # 将事件推送到所有匹配的订阅客户端，自动继承子 run 归属并按 TTL 清理已结束 run
    async def handle(self, event: BaseModel) -> None:
        event_dict = event.model_dump()
        event_type: str = str(event_dict.get("type", ""))
        run_id: str | None = event_dict.get("run_id")
        session_id: str | None = event_dict.get("session_id")
        parent_run_id: str | None = event_dict.get("parent_run_id")

        if event_type == "run.started" and run_id and session_id:
            self.bind_run(run_id, session_id)
        elif event_type == "subagent.started" and run_id and parent_run_id:
            parent_sid = self._run_to_session.get(parent_run_id)
            if parent_sid:
                self.bind_run(run_id, parent_sid)

        resolved_sid = session_id or self.resolve_session_id(run_id)
        resolved_uid = event_dict.get("user_id") or self.resolve_user_id(run_id, resolved_sid)

        dead: list[asyncio.StreamWriter] = []

        for sub in list(self._subscriptions):
            if not self._matches_topic(event_type, sub.topics):
                continue
            if not self._matches_scope(run_id, resolved_sid, resolved_uid, sub.scope):
                continue
            try:
                envelope = EventPushEnvelope(event=event_dict)
                sub.writer.write(envelope.model_dump_json().encode() + b"\n")
                await sub.writer.drain()
                if self._trace is not None:
                    client_id = str(sub.writer.get_extra_info("peername", "<unknown>"))
                    self._trace.emit(
                        TraceRecord(
                            ts=_now(),
                            direction="CORE→CLIENT",
                            layer="ipc",
                            kind="push",
                            run_id=run_id,
                            client_id=client_id,
                            data={"sub_id": sub.sub_id, "event_type": event_type},
                        )
                    )
            except (ConnectionResetError, BrokenPipeError, OSError):
                logger.debug("dead connection for sub %s, scheduling cleanup", sub.sub_id)
                dead.append(sub.writer)

        for writer in dead:
            self.unsubscribe(writer)

        if event_type in ("run.finished", "subagent.finished") and run_id:
            if run_id in self._run_to_session:
                self._run_finished_at[run_id] = time.monotonic()
            self._evict_expired_runs()
        elif event_type == "session.closed" and resolved_sid:
            self._evict_expired_runs()

    # 回收超过 TTL 或超过容量上限的已完成 run 映射，避免长跑内存泄漏
    def _evict_expired_runs(self) -> None:
        now = time.monotonic()
        if self._run_ttl_s >= 0:
            expired = [
                rid
                for rid, finished_at in self._run_finished_at.items()
                if now - finished_at >= self._run_ttl_s
            ]
            for rid in expired:
                self._run_finished_at.pop(rid, None)
                self._run_to_session.pop(rid, None)

        overflow = len(self._run_finished_at) - self._max_finished_runs
        if overflow > 0:
            oldest = sorted(self._run_finished_at.items(), key=lambda kv: kv[1])[:overflow]
            for rid, _ in oldest:
                self._run_finished_at.pop(rid, None)
                self._run_to_session.pop(rid, None)

    # 检查事件类型是否匹配订阅的 topic 列表（支持 fnmatch glob 模式）
    @staticmethod
    def _matches_topic(event_type: str, topics: list[str]) -> bool:
        return any(fnmatch.fnmatch(event_type, pattern) for pattern in topics)

    # 检查事件是否匹配订阅 scope（global / run:<id> / session:<id> / user:<id>）
    @staticmethod
    def _matches_scope(
        run_id: str | None,
        session_id: str | None,
        user_id: str | None,
        scope: str,
    ) -> bool:
        if scope == "global":
            return True
        if scope.startswith("run:"):
            return run_id is not None and run_id == scope[4:]
        if scope.startswith("session:"):
            return session_id is not None and session_id == scope[8:]
        if scope.startswith("user:"):
            return user_id is not None and user_id == scope[5:]
        return False
