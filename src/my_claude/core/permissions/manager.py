from __future__ import annotations

import asyncio
import datetime
import logging
import re
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from datetime import UTC
from pathlib import Path
from typing import Any

from my_claude.core.bus.envelope import FORBIDDEN, HandlerError
from my_claude.core.permissions.policy import (
    DEFAULT_POLICIES,
    PermissionDecision,
    ToolPolicy,
    matches_outside_cwd,
    param_preview,
)
from my_claude.core.permissions.storage import load_policy_file, save_policy_file

logger = logging.getLogger(__name__)


def _now() -> str:
    return datetime.datetime.now(UTC).isoformat()


@dataclass
class _PendingRequest:
    future: asyncio.Future[str]
    session_id: str
    tool_name: str
    user_id: str = "local"


# 管理工具调用权限：策略评估、用户审批挂起、按租户隔离的 session/持久化 always 缓存与超时
class PermissionManager:
    def __init__(
        self,
        policies: dict[str, ToolPolicy] | None = None,
        *,
        policy_file: Path | None = None,
        users_dir: Path | None = None,
        timeout_s: float = 60.0,
    ) -> None:
        self._policies: dict[str, ToolPolicy] = policies or dict(DEFAULT_POLICIES)
        # tool_use_id → pending Future + metadata
        self._pending: dict[str, _PendingRequest] = {}
        # (user_id, session_id, tool_name) → "allow" | "deny"（内存，重启丢失）
        self._session_always: dict[tuple[str, str, str], str] = {}
        # 单机遗留 policy_file 与多租户 users_dir（users/<uid>/policy.toml）
        self._policy_file = policy_file
        self._users_dir = users_dir.expanduser() if users_dir is not None else None
        # user_id → {tool_name: "allow" | "deny"}
        self._persistent_by_user: dict[str, dict[str, str]] = {}
        if self._users_dir is None and policy_file is not None:
            self._persistent_by_user["local"] = load_policy_file(policy_file)
        # 0 表示不超时
        self._timeout_s = timeout_s

    # 返回指定用户对应的 policy.toml 路径（多租户按用户目录，单机返回全局 policy_file）
    def _user_policy_file(self, user_id: str) -> Path | None:
        if self._users_dir is not None:
            return self._users_dir / user_id / "policy.toml"
        return self._policy_file

    # 获取指定用户的持久化 always 缓存字典（多租户按需从磁盘懒加载）
    def _get_persistent(self, user_id: str) -> dict[str, str]:
        cached = self._persistent_by_user.get(user_id)
        if cached is not None:
            return cached
        pfile = self._user_policy_file(user_id)
        loaded = load_policy_file(pfile) if pfile is not None else {}
        self._persistent_by_user[user_id] = loaded
        return loaded

    # 对工具名 + 参数执行 4 层静态评估，不挂起
    def evaluate(self, tool_name: str, params: dict[str, Any]) -> PermissionDecision:
        from my_claude.core.permissions.policy import evaluate

        policy = self._policies.get(tool_name)
        return evaluate(tool_name, params, policy)

    # 检查权限；如需 ask 则向客户端发事件并等待响应；返回 (allowed, decision_str)
    async def check_and_wait(
        self,
        tool_use_id: str,
        tool_name: str,
        params: dict[str, Any],
        session_id: str,
        event_emitter: Callable[[dict[str, Any]], Awaitable[None]],
        *,
        user_id: str = "local",
    ) -> tuple[bool, str]:
        command = str(params.get("command", "")) if tool_name == "bash" else ""
        policy = self._policies.get(tool_name)

        # Tier 1: deny_patterns（bash only，不可被缓存绕过）
        if command and policy:
            for pat in policy.deny_patterns:
                if re.search(pat, command):
                    logger.debug("permission: deny_pattern hit tool=%s", tool_name)
                    return False, "auto_deny"

        # Tier 2: OUTSIDE_CWD_HEURISTICS（bash only，强制 ASK，不可被任何缓存绕过）
        outside_cwd = bool(command and matches_outside_cwd(command))

        if not outside_cwd:
            # Tier 3: session always 缓存（按 user_id + session_id + tool 隔离）
            session_key = (user_id, session_id, tool_name)
            if session_key in self._session_always:
                cached = self._session_always[session_key]
                logger.debug(
                    "permission: session cache hit user=%s tool=%s decision=%s",
                    user_id,
                    tool_name,
                    cached,
                )
                return cached == "allow", f"auto_{cached}"

            # Tier 4: persistent always（按 user_id 隔离，跨 session 仅对本人有效）
            persistent = self._get_persistent(user_id)
            if tool_name in persistent:
                cached = persistent[tool_name]
                logger.debug(
                    "permission: persistent cache hit user=%s tool=%s decision=%s",
                    user_id,
                    tool_name,
                    cached,
                )
                return cached == "allow", f"auto_{cached}"

            # Tier 5: allow_patterns（bash only）
            if command and policy:
                for pat in policy.allow_patterns:
                    if re.search(pat, command):
                        return True, "auto_allow"

            # Tier 6: tool default
            if policy is not None:
                if policy.default == PermissionDecision.ALLOW:
                    return True, "auto_allow"
                if policy.default == PermissionDecision.DENY:
                    return False, "auto_deny"
            # default == ASK（bash、unknown tool）→ fall through to Future

        # ASK 路径（来自 OUTSIDE_CWD 强制 ASK，或 default=ASK）
        loop = asyncio.get_running_loop()
        future: asyncio.Future[str] = loop.create_future()
        self._pending[tool_use_id] = _PendingRequest(
            future=future,
            session_id=session_id,
            tool_name=tool_name,
            user_id=user_id,
        )

        await event_emitter(
            {
                "type": "permission.requested",
                "tool_use_id": tool_use_id,
                "tool_name": tool_name,
                "params": params,
                "param_preview": param_preview(tool_name, params),
                "session_id": session_id,
                "ts": _now(),
            }
        )

        try:
            if self._timeout_s > 0:
                raw = await asyncio.wait_for(future, timeout=self._timeout_s)
            else:
                raw = await future
        except TimeoutError:
            self._pending.pop(tool_use_id, None)
            logger.info("permission: timeout tool_use_id=%s tool=%s", tool_use_id, tool_name)
            return False, "timeout"

        allowed = self._apply_response(raw, user_id, session_id, tool_name)
        return allowed, raw

    # 处理客户端返回的审批决策，校验审批人归属后 resolve 对应 Future
    def respond(
        self,
        tool_use_id: str,
        decision: str,
        *,
        caller_id: str | None = None,
        is_admin: bool = False,
    ) -> None:
        req = self._pending.get(tool_use_id)
        if req is None:
            logger.warning("permission.respond: unknown tool_use_id=%s", tool_use_id)
            return
        if caller_id is not None and not is_admin and req.user_id != caller_id:
            raise HandlerError(FORBIDDEN, "cannot respond to another user's permission request")
        self._pending.pop(tool_use_id, None)
        if not req.future.done():
            req.future.set_result(decision)

    # 应用审批决策，仅更新当前用户的 session + persistent 缓存，返回是否放行
    def _apply_response(
        self,
        decision: str,
        user_id: str,
        session_id: str,
        tool_name: str,
    ) -> bool:
        allow = decision in ("allow_once", "always_allow")
        if decision in ("always_allow", "always_deny"):
            val = "allow" if decision == "always_allow" else "deny"
            self._session_always[(user_id, session_id, tool_name)] = val
            persistent = self._get_persistent(user_id)
            persistent[tool_name] = val
            pfile = self._user_policy_file(user_id)
            logger.info(
                "permission: always %s user=%s tool=%s policy_file=%s",
                val,
                user_id,
                tool_name,
                pfile,
            )
            if pfile is not None:
                try:
                    save_policy_file(persistent, pfile)
                    logger.info("permission: policy.toml written path=%s", pfile)
                except Exception:
                    logger.exception("permission: failed to write policy.toml path=%s", pfile)
        return allow

    # 客户端断连时拒绝该 session 所有待审批请求，防止 Future 永久挂起
    def cancel_session(self, session_id: str, reason: str = "client_disconnected") -> None:
        to_cancel = [
            uid for uid, req in self._pending.items() if req.session_id == session_id
        ]
        for uid in to_cancel:
            req = self._pending.pop(uid)
            if not req.future.done():
                logger.debug(
                    "permission: cancel pending tool_use_id=%s reason=%s", uid, reason
                )
                req.future.set_result("deny_once")

    # 客户端断连且该用户无其他活跃连接时，拒绝该用户所有待审批请求
    def cancel_user(self, user_id: str, reason: str = "client_disconnected") -> None:
        to_cancel = [
            uid for uid, req in self._pending.items() if req.user_id == user_id
        ]
        for uid in to_cancel:
            req = self._pending.pop(uid)
            if not req.future.done():
                logger.debug(
                    "permission: cancel user pending user=%s tool_use_id=%s reason=%s",
                    user_id,
                    uid,
                    reason,
                )
                req.future.set_result("deny_once")

    # 守护进程停机时拒绝所有尚未响应的审批请求，避免阻塞优雅退出
    def cancel_all(self, reason: str = "daemon_shutdown") -> None:
        for uid in list(self._pending.keys()):
            req = self._pending.pop(uid)
            if not req.future.done():
                logger.debug("permission: cancel pending tool_use_id=%s reason=%s", uid, reason)
                req.future.set_result("deny_once")
