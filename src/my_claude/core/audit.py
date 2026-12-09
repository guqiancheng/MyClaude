from __future__ import annotations

import asyncio
import json
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any

from pydantic import BaseModel

if TYPE_CHECKING:
    from my_claude.core.transport.ipc_broadcaster import IpcEventBroadcaster

_DEFAULT_MAX_BYTES = 20 * 1024 * 1024  # 20 MB 轮转阈值


def _now() -> str:
    return datetime.now(UTC).isoformat()


class UsageAuditor:
    # 订阅 EventBus，按用户/会话/模型将 Token 消耗与权限审批记录加锁落盘并支持按大小轮转
    def __init__(
        self,
        audit_dir: Path,
        *,
        broadcaster: IpcEventBroadcaster | None = None,
        max_bytes: int = _DEFAULT_MAX_BYTES,
    ) -> None:
        self._audit_dir = audit_dir.expanduser()
        self._broadcaster = broadcaster
        self._max_bytes = max_bytes
        self._lock = asyncio.Lock()
        self._run_models: dict[str, str] = {}

    # EventBus 回调：跟踪模型选择，落盘 llm.usage 与 permission 决策审计日志
    async def handle(self, event: BaseModel) -> None:
        data = event.model_dump()
        etype = str(data.get("type", ""))
        run_id: str | None = data.get("run_id")

        if etype == "llm.model_selected" and run_id:
            self._run_models[run_id] = str(data.get("model", "unknown"))
            return

        if etype == "llm.usage":
            session_id = (
                self._broadcaster.resolve_session_id(run_id)
                if self._broadcaster is not None
                else None
            )
            user_id = (
                self._broadcaster.resolve_user_id(run_id=run_id, session_id=session_id)
                if self._broadcaster is not None
                else None
            ) or "local"
            row: dict[str, Any] = {
                "ts": data.get("ts") or _now(),
                "user_id": user_id,
                "session_id": session_id or "",
                "run_id": run_id or "",
                "model": self._run_models.get(run_id or "", "unknown"),
                "input_tokens": int(data.get("input_tokens", 0)),
                "output_tokens": int(data.get("output_tokens", 0)),
                "cache_read_input_tokens": int(data.get("cache_read_input_tokens", 0)),
                "cache_creation_input_tokens": int(data.get("cache_creation_input_tokens", 0)),
            }
            await self._append_jsonl(self._audit_dir / "usage.jsonl", row)
            return

        if etype in ("permission.granted", "permission.denied"):
            session_id = (
                self._broadcaster.resolve_session_id(run_id)
                if self._broadcaster is not None
                else None
            )
            user_id = (
                self._broadcaster.resolve_user_id(run_id=run_id, session_id=session_id)
                if self._broadcaster is not None
                else None
            ) or "local"
            perm_row: dict[str, Any] = {
                "ts": data.get("ts") or _now(),
                "event": etype,
                "user_id": user_id,
                "session_id": session_id or "",
                "run_id": run_id or "",
                "tool_use_id": str(data.get("tool_use_id", "")),
                "decision": str(data.get("decision", "")),
            }
            await self._append_jsonl(self._audit_dir / "permissions.jsonl", perm_row)
            return

        if etype == "run.finished" and run_id:
            self._run_models.pop(run_id, None)

    # 加锁写入单条 JSONL 记录，超阈值时先滚动备份为 .1 文件
    async def _append_jsonl(self, path: Path, row: dict[str, Any]) -> None:
        line = json.dumps(row, ensure_ascii=False) + "\n"
        async with self._lock:
            path.parent.mkdir(parents=True, exist_ok=True)
            if self._max_bytes > 0 and path.exists() and path.stat().st_size >= self._max_bytes:
                rotated = path.with_suffix(path.suffix + ".1")
                if rotated.exists():
                    rotated.unlink()
                path.rename(rotated)
            with path.open("a", encoding="utf-8") as f:
                f.write(line)
