from __future__ import annotations

import asyncio
import datetime
import fnmatch
import hmac
import json
import logging
import signal
import time
from datetime import UTC
from pathlib import Path
from typing import Any

from pydantic import BaseModel

import my_claude
from my_claude.core.audit import UsageAuditor
from my_claude.core.auth import LOCAL_ADMIN, AuthManager, UserIdentity
from my_claude.core.bus.commands import (
    AgentRunCommand,
    AgentRunResult,
    AuthLoginCommand,
    AuthLoginResult,
    EventSubscribeCommand,
    EventSubscribeResult,
    PermissionRespondCommand,
    PermissionRespondResult,
    PongResult,
    SessionCloseCommand,
    SessionCloseResult,
    SessionCompactCommand,
    SessionCompactResult,
    SessionCreateCommand,
    SessionCreateResult,
    SessionGetHistoryCommand,
    SessionGetHistoryResult,
    SessionInfo,
    SessionListCommand,
    SessionListResult,
    SessionSendMessageCommand,
    SessionSendMessageResult,
)
from my_claude.core.bus.envelope import (
    FORBIDDEN,
    INVALID_PARAMS,
    EventPushEnvelope,
    HandlerError,
)
from my_claude.core.config import MyClaudeConfig, get_config
from my_claude.core.events.bus import EventBus
from my_claude.core.limits import ConcurrencyLimiter
from my_claude.core.llm.provider import AnthropicProvider
from my_claude.core.logging_setup import setup_logging
from my_claude.core.mcp.server import McpServerManager
from my_claude.core.permissions.manager import PermissionManager
from my_claude.core.permissions.storage import load_policy_file
from my_claude.core.runner import AgentRunner
from my_claude.core.runs import events_file, new_run_id
from my_claude.core.session import SessionManager, TenantSessionStore
from my_claude.core.tools.builtin.bash import BashExecutor
from my_claude.core.trace.record import TraceRecord
from my_claude.core.trace.writer import TraceWriter
from my_claude.core.transport.ipc_broadcaster import IpcEventBroadcaster
from my_claude.core.transport.socket_server import (
    SocketServer,
    get_connection_user,
    get_connection_writer,
    redact_payload,
)
from my_claude.sandbox.client import DisabledBashExecutor, RemoteSandboxExecutor

logger = logging.getLogger(__name__)


def _now() -> str:
    return datetime.datetime.now(UTC).isoformat()


# 跨平台安装 SIGINT/SIGTERM 退出处理器（Windows 不支持 add_signal_handler 时回退到 signal.signal）
def _install_signal_handlers(shutdown: asyncio.Event) -> None:
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            loop.add_signal_handler(sig, shutdown.set)
        except (NotImplementedError, ValueError):
            try:
                signal.signal(sig, lambda _s, _f: loop.call_soon_threadsafe(shutdown.set))
            except (OSError, ValueError):
                pass


# 根据沙箱配置构造命令执行器；多租户模式下禁止默认回落 local（fail-closed）
def _build_bash_executor(config: MyClaudeConfig, *, multi_tenant: bool) -> BashExecutor | None:
    if config.sandbox.mode == "remote":
        if not config.sandbox.url:
            raise SystemExit("Config error: sandbox.url is required when sandbox.mode='remote'")
        logger.info("sandbox enabled: mode=remote url=%s", config.sandbox.url)
        return RemoteSandboxExecutor(config.sandbox.url, token=config.sandbox.token)
    if config.sandbox.mode == "disabled":
        logger.info("sandbox enabled: mode=disabled (bash tool blocked)")
        return DisabledBashExecutor()
    if multi_tenant and not config.sandbox.allow_local_in_multitenant:
        raise SystemExit(
            "Config error: multi-tenant mode requires sandbox.mode='remote' or 'disabled' "
            "(set MYCLAUDE_SANDBOX_ALLOW_LOCAL_IN_MULTITENANT=true only for trusted local testing)"
        )
    return None


class CoreApp:
    def __init__(self) -> None:
        self._start_time = time.monotonic()
        self._bus = EventBus()
        self._broadcaster: IpcEventBroadcaster | None = None
        self._trace: TraceWriter | None = None
        self._config: MyClaudeConfig | None = None
        self._running_runs: set[asyncio.Task[Any]] = set()
        self._sessions: SessionManager | None = None
        self._tenant_store: TenantSessionStore | None = None
        self._permission_manager: PermissionManager | None = None
        self._mcp_manager: McpServerManager | None = None
        self._auth_manager: AuthManager | None = None
        self._server: SocketServer | None = None
        self._limiter: ConcurrencyLimiter | None = None
        self._auditor: UsageAuditor | None = None

    # 客户端断开时及时取消该连接关联的挂起审批，避免协程空等超时
    def _on_client_disconnect(
        self,
        writer: asyncio.StreamWriter,
        identity: UserIdentity | None,
    ) -> None:
        if self._permission_manager is None:
            return
        if self._broadcaster is not None:
            for sid in self._broadcaster.get_subscribed_sessions(writer):
                if not self._broadcaster.has_other_session_subscriber(sid, exclude_writer=writer):
                    self._permission_manager.cancel_session(sid, reason="client_disconnected")
        if identity is not None and self._server is not None:
            if not self._server.has_active_user(identity.user_id, exclude_writer=writer):
                self._permission_manager.cancel_user(
                    identity.user_id, reason="client_disconnected"
                )

    # 处理 auth.login 请求，校验令牌并绑定连接身份（仅采信通过网关密钥鉴权的 client_ip）
    async def _auth_login_handler(self, params: dict[str, Any]) -> AuthLoginResult:
        cmd = AuthLoginCommand.model_validate(params)
        writer = get_connection_writer()
        peer = writer.get_extra_info("peername", "<unknown>")
        peer_ip = str(peer[0]) if isinstance(peer, tuple) and peer else str(peer)
        trusted_secret = self._config.auth.trusted_gateway_secret if self._config else ""
        if (
            cmd.client_ip
            and trusted_secret
            and hmac.compare_digest(
                cmd.gateway_secret.encode("utf-8"),
                trusted_secret.encode("utf-8"),
            )
        ):
            client_key = f"{peer_ip}:{cmd.client_ip}"
        else:
            client_key = peer_ip
        t0 = time.monotonic()

        if self._auth_manager is None:
            identity = LOCAL_ADMIN
        else:
            identity = self._auth_manager.authenticate(cmd.token, client_key=client_key)

        if self._server is not None:
            self._server.set_connection_user(writer, identity)

        elapsed_ms = int((time.monotonic() - t0) * 1000)
        logger.info(
            "auth.login succeeded user_id=%s role=%s client=%s elapsed_ms=%d",
            identity.user_id,
            identity.role,
            client_key,
            elapsed_ms,
        )
        return AuthLoginResult(user_id=identity.user_id, role=identity.role)

    # 处理 core.ping 请求，返回服务版本、运行时长和接收时间
    async def _ping_handler(self, params: dict[str, Any]) -> PongResult:
        client = params.get("client", "unknown")
        logger.debug("ping from %s", client)
        return PongResult(
            server_version=my_claude.__version__,
            uptime_ms=int((time.monotonic() - self._start_time) * 1000),
            received_at=datetime.datetime.now(datetime.UTC).isoformat(),
        )

    # 将 EventBus 事件写入 trace（作为 EventBus 订阅者），写入前执行敏感信息脱敏
    async def _trace_event_handler(self, event: BaseModel) -> None:
        assert self._trace is not None
        event_dict = redact_payload(event.model_dump())
        self._trace.emit(
            TraceRecord(
                ts=_now(),
                direction="CORE",
                layer="event",
                kind="event",
                run_id=event_dict.get("run_id"),
                data=event_dict,
            )
        )

    # 解析并校验单机回环模式的会话项目目录；多租户模式一律丢弃客户端传入的 cwd
    def _resolve_local_cwd(self, raw_cwd: str | None) -> str | None:
        if self._config is not None and self._config.auth.enabled:
            return None
        if not raw_cwd:
            return None
        writer = get_connection_writer()
        peer = writer.get_extra_info("peername")
        peer_ip = str(peer[0]) if isinstance(peer, tuple) and peer else ""
        if peer_ip not in {"127.0.0.1", "::1", "::ffff:127.0.0.1"}:
            raise HandlerError(FORBIDDEN, "custom cwd is only allowed from loopback connections")
        if "\x00" in raw_cwd:
            raise HandlerError(INVALID_PARAMS, "invalid cwd: NUL byte not allowed")
        candidate = Path(raw_cwd).expanduser()
        if not candidate.is_absolute():
            raise HandlerError(INVALID_PARAMS, f"cwd must be an absolute path: {raw_cwd}")
        resolved = candidate.resolve()
        if not resolved.is_dir():
            raise HandlerError(INVALID_PARAMS, f"cwd directory does not exist: {raw_cwd}")
        return str(resolved)

    # 启动一次 agent run：异步创建 AgentRunner 并立即返回 run_id
    async def _agent_run_handler(self, params: dict[str, Any]) -> AgentRunResult:
        assert self._sessions is not None
        cmd = AgentRunCommand.model_validate(params)
        user = get_connection_user()
        effective_cwd = self._resolve_local_cwd(cmd.cwd)
        session = await self._sessions.create(
            mode="one_shot",
            title=cmd.goal[:40],
            user_id=user.user_id,
            cwd=effective_cwd,
        )
        run_id = new_run_id()
        if self._broadcaster is not None:
            self._broadcaster.bind_run(run_id, session.id, user_id=user.user_id)
        run_task = asyncio.create_task(
            self._sessions.send_message(
                session.id,
                cmd.goal,
                run_id=run_id,
                caller_id=user.user_id,
                is_admin=user.is_admin,
            )
        )
        self._running_runs.add(run_task)
        run_task.add_done_callback(self._running_runs.discard)
        return AgentRunResult(run_id=run_id)

    # 创建 chat 或 one_shot session，并返回 session_id
    async def _session_create_handler(self, params: dict[str, Any]) -> SessionCreateResult:
        assert self._sessions is not None
        cmd = SessionCreateCommand.model_validate(params)
        user = get_connection_user()
        effective_cwd = self._resolve_local_cwd(cmd.cwd)
        session = await self._sessions.create(
            mode=cmd.mode,
            title=cmd.title,
            user_id=user.user_id,
            cwd=effective_cwd,
        )
        return SessionCreateResult(session_id=session.id, status=session.status)

    # 向 session 发送一条用户消息并同步等待对应 run 完成（校验归属权）
    async def _session_send_handler(self, params: dict[str, Any]) -> SessionSendMessageResult:
        assert self._sessions is not None
        cmd = SessionSendMessageCommand.model_validate(params)
        user = get_connection_user()
        run_id = await self._sessions.send_message(
            cmd.session_id,
            cmd.content,
            caller_id=user.user_id,
            is_admin=user.is_admin,
        )
        return SessionSendMessageResult(run_id=run_id)

    # 返回 session 的完整 Anthropic messages 历史（校验归属权）
    async def _session_history_handler(self, params: dict[str, Any]) -> SessionGetHistoryResult:
        assert self._sessions is not None
        cmd = SessionGetHistoryCommand.model_validate(params)
        user = get_connection_user()
        messages = await self._sessions.get_history(
            cmd.session_id,
            caller_id=user.user_id,
            is_admin=user.is_admin,
        )
        return SessionGetHistoryResult(messages=messages)

    # 列举当前用户可见的会话分页列表（admin 可查看全量）
    async def _session_list_handler(self, params: dict[str, Any]) -> SessionListResult:
        assert self._sessions is not None
        cmd = SessionListCommand.model_validate(params)
        user = get_connection_user()
        sessions, total = await self._sessions.list_sessions(
            caller_id=user.user_id,
            is_admin=user.is_admin,
            limit=cmd.limit,
            offset=cmd.offset,
        )
        return SessionListResult(
            sessions=[
                SessionInfo(
                    session_id=s.id,
                    mode=s.mode,
                    status=s.status,
                    title=s.title,
                    created_at=s.created_at,
                    updated_at=s.updated_at,
                    user_id=s.user_id,
                )
                for s in sessions
            ],
            total=total,
        )

    # 接收客户端权限审批响应，校验归属人后 resolve 对应挂起的 Future
    async def _permission_respond_handler(self, params: dict[str, Any]) -> PermissionRespondResult:
        cmd = PermissionRespondCommand.model_validate(params)
        user = get_connection_user()
        logger.info(
            "permission.respond received user_id=%s tool_use_id=%s decision=%s",
            user.user_id,
            cmd.tool_use_id,
            cmd.decision,
        )
        if self._permission_manager is None:
            logger.error("permission.respond: PermissionManager not initialized")
            return PermissionRespondResult()
        self._permission_manager.respond(
            cmd.tool_use_id,
            cmd.decision,
            caller_id=user.user_id,
            is_admin=user.is_admin,
        )
        return PermissionRespondResult()

    # 手动压缩 session thread，将摘要持久化写入 thread.jsonl（校验归属权）
    async def _session_compact_handler(self, params: dict[str, Any]) -> SessionCompactResult:
        assert self._sessions is not None
        cmd = SessionCompactCommand.model_validate(params)
        user = get_connection_user()
        result = await self._sessions.compact(
            cmd.session_id,
            cmd.focus,
            caller_id=user.user_id,
            is_admin=user.is_admin,
        )
        return result  # type: ignore[no-any-return]

    # 关闭 session 并返回 closed 状态（校验归属权）
    async def _session_close_handler(self, params: dict[str, Any]) -> SessionCloseResult:
        assert self._sessions is not None
        cmd = SessionCloseCommand.model_validate(params)
        user = get_connection_user()
        await self._sessions.close(
            cmd.session_id,
            caller_id=user.user_id,
            is_admin=user.is_admin,
        )
        return SessionCloseResult(status="closed")

    # 注册客户端事件订阅，先校验 scope 与 replay_from_run 归属，再回放历史并接收实时流
    async def _subscribe_handler(self, params: dict[str, Any]) -> EventSubscribeResult:
        cmd = EventSubscribeCommand.model_validate(params)
        writer = get_connection_writer()
        user = get_connection_user()

        self._authorize_subscribe(user.user_id, user.is_admin, cmd.scope, cmd.replay_from_run)

        replayed_count = 0
        if cmd.replay_from_run is not None:
            replayed_count = await self._replay_events(
                cmd.replay_from_run,
                writer,
                cmd.topics,
                user_id=None if user.is_admin else user.user_id,
            )

        assert self._broadcaster is not None
        sub_id = self._broadcaster.subscribe(writer, cmd.topics, cmd.scope)
        return EventSubscribeResult(subscription_id=sub_id, replayed_count=replayed_count)

    # 校验事件订阅 scope 与 replay_from_run 的租户归属权（admin 全通，普通用户仅限本人资源）
    def _authorize_subscribe(
        self,
        user_id: str,
        is_admin: bool,
        scope: str,
        replay_from_run: str | None,
    ) -> None:
        if scope == "global":
            if not is_admin:
                raise HandlerError(FORBIDDEN, "global scope requires admin role")
        elif scope.startswith("user:"):
            target_uid = scope[5:]
            if not target_uid:
                raise HandlerError(INVALID_PARAMS, "invalid user scope")
            if not is_admin and target_uid != user_id:
                raise HandlerError(FORBIDDEN, "cannot subscribe to another user's events")
        elif scope.startswith("session:"):
            target_sid = scope[8:]
            if not target_sid:
                raise HandlerError(INVALID_PARAMS, "invalid session scope")
            if not is_admin:
                owner = self._resolve_session_owner(target_sid)
                if owner != user_id:
                    raise HandlerError(FORBIDDEN, "cannot subscribe to this session")
        elif scope.startswith("run:"):
            target_rid = scope[4:]
            if not target_rid:
                raise HandlerError(INVALID_PARAMS, "invalid run scope")
            if not is_admin:
                owner = self._resolve_run_owner(target_rid)
                if owner != user_id:
                    raise HandlerError(FORBIDDEN, "cannot subscribe to this run")
        else:
            raise HandlerError(INVALID_PARAMS, f"unsupported scope: {scope}")

        if replay_from_run is not None and not is_admin:
            replay_owner = self._resolve_run_owner(replay_from_run)
            if replay_owner != user_id:
                raise HandlerError(FORBIDDEN, "cannot replay another user's run")

    # 解析指定 session_id 的归属 user_id（优先查会话管理器，回退查广播器）
    def _resolve_session_owner(self, session_id: str) -> str | None:
        if self._sessions is not None:
            owner = self._sessions.get_session_owner(session_id)
            if owner is not None:
                return owner
        if self._broadcaster is not None:
            return self._broadcaster.resolve_user_id(session_id=session_id)
        return None

    # 解析指定 run_id 的归属 user_id（优先查广播器路由表，回退查会话管理器）
    def _resolve_run_owner(self, run_id: str) -> str | None:
        if self._broadcaster is not None:
            owner = self._broadcaster.resolve_user_id(run_id=run_id)
            if owner is not None:
                return owner
        if self._sessions is not None:
            found = self._sessions.find_run_owner(run_id)
            if found is not None:
                return found[1]
        return None

    # 从 events.jsonl 向 writer 回放匹配 topic 的历史事件（按租户范围定位文件），返回已回放条数
    async def _replay_events(
        self,
        run_id: str,
        writer: asyncio.StreamWriter,
        topics: list[str],
        *,
        user_id: str | None = None,
    ) -> int:
        path: Path | None = None
        if self._tenant_store is not None:
            path = self._tenant_store.find_run_events_file(run_id, user_id=user_id)
        if path is None:
            legacy_run = events_file(run_id)
            if legacy_run.exists() and (user_id is None or user_id == "local"):
                path = legacy_run
        if path is None or not path.exists():
            return 0

        count = 0
        for line in path.read_text().splitlines():
            if not line:
                continue
            try:
                event = json.loads(line)
            except json.JSONDecodeError:
                continue
            event_type: str = event.get("type", "")
            if not any(fnmatch.fnmatch(event_type, p) for p in topics):
                continue
            envelope = EventPushEnvelope(event=event)
            writer.write(envelope.model_dump_json().encode() + b"\n")
            count += 1

        if count:
            await writer.drain()
        return count

    # 启动守护进程：加载配置、初始化日志、启动 trace、启动 TCP 服务器，并等待退出信号
    async def run(self) -> None:
        self._start_time = time.monotonic()
        self._config = get_config()
        setup_logging(self._config)

        if self._config.trace.enabled:
            trace_path = Path(self._config.trace.file).expanduser()
            self._trace = TraceWriter(trace_path)
            await self._trace.start()
            self._bus.subscribe(self._trace_event_handler)

        if self._config.auth.enabled:
            self._auth_manager = AuthManager.from_toml(
                self._config.auth_users_path,
                max_failed_attempts=self._config.auth.max_failed_attempts,
                lockout_s=self._config.auth.lockout_s,
            )
            logger.info(
                "auth enabled: %d active user(s) loaded from %s",
                self._auth_manager.active_user_count(),
                self._config.auth_users_path,
            )

        multi_tenant = self._config.auth.enabled
        policy_file = self._config.policy_path
        self._permission_manager = PermissionManager(
            policy_file=None if multi_tenant else policy_file,
            users_dir=self._config.users_path if multi_tenant else None,
            timeout_s=self._config.permission.timeout_s,
        )
        logger.info(
            "permission manager: multi_tenant=%s timeout_s=%.1f persistent=%d entries",
            multi_tenant,
            self._config.permission.timeout_s,
            0 if multi_tenant else len(load_policy_file(policy_file)),
        )

        self._broadcaster = IpcEventBroadcaster(trace=self._trace)
        self._bus.subscribe(self._broadcaster.handle)
        self._auditor = UsageAuditor(self._config.audit_path, broadcaster=self._broadcaster)
        self._bus.subscribe(self._auditor.handle)
        self._limiter = ConcurrencyLimiter(
            max_global=self._config.llm.max_concurrency,
            max_per_user=self._config.llm.per_user_concurrency,
        )
        store = TenantSessionStore(self._config.data_path, multi_tenant=multi_tenant)
        self._tenant_store = store
        assert self._config is not None
        compact_provider = AnthropicProvider(
            self._config.llm.default_model,
            base_url=self._config.llm.base_url,
        )

        self._mcp_manager = McpServerManager()
        if self._config.mcp.servers:
            mcp_servers = list(self._config.mcp.servers)
            if multi_tenant and not self._config.mcp.allow_stdio_in_multitenant:
                filtered = []
                for srv in mcp_servers:
                    if srv.transport == "stdio":
                        logger.warning(
                            "mcp: skipping stdio server '%s' in multi-tenant mode "
                            "(use tcp transport or set "
                            "MYCLAUDE_MCP_ALLOW_STDIO_IN_MULTITENANT=true)",
                            srv.name,
                        )
                    else:
                        filtered.append(srv)
                mcp_servers = filtered
            if mcp_servers:
                logger.info("mcp: starting %d server(s)", len(mcp_servers))
                await self._mcp_manager.start_all(mcp_servers)

        bash_executor: BashExecutor | None = _build_bash_executor(
            self._config, multi_tenant=multi_tenant
        )

        self._sessions = SessionManager(
            store,
            runner_factory=lambda: AgentRunner(
                self._config,  # type: ignore[arg-type]
                bus=self._bus,
                trace=self._trace,
                permission_manager=self._permission_manager,
                mcp_manager=self._mcp_manager,
                limiter=self._limiter,
                bash_executor=bash_executor,
            ),
            bus=self._bus,
            provider=compact_provider,
            broadcaster=self._broadcaster,
        )

        server = SocketServer(
            self._config.host,
            self._config.port,
            self._broadcaster,
            trace=self._trace,
            auth_enabled=self._config.auth.enabled,
            on_disconnect=self._on_client_disconnect,
        )
        self._server = server
        server.register("core.ping", self._ping_handler)
        server.register("auth.login", self._auth_login_handler)
        server.register("agent.run", self._agent_run_handler)
        server.register("event.subscribe", self._subscribe_handler)
        server.register("session.create", self._session_create_handler)
        server.register("session.send_message", self._session_send_handler)
        server.register("session.get_history", self._session_history_handler)
        server.register("session.list", self._session_list_handler)
        server.register("session.close", self._session_close_handler)
        server.register("permission.respond", self._permission_respond_handler)
        server.register("session.compact", self._session_compact_handler)

        addr = await server.start()
        logger.info("myclaude-core %s listening addr=%s", my_claude.__version__, addr)
        logger.info("config: %s", self._config)

        shutdown = asyncio.Event()
        _install_signal_handlers(shutdown)

        await shutdown.wait()

        logger.info("shutting down")
        if self._permission_manager is not None:
            self._permission_manager.cancel_all(reason="daemon_shutdown")
        for run_task in list(self._running_runs):
            run_task.cancel()
        if self._running_runs:
            await asyncio.gather(*self._running_runs, return_exceptions=True)
        if self._mcp_manager is not None:
            await self._mcp_manager.stop_all()
        await server.stop()
        if self._trace is not None:
            await self._trace.stop()


# 同步入口：启动 CoreApp 事件循环
def run() -> None:
    asyncio.run(CoreApp().run())
