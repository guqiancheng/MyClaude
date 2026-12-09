from __future__ import annotations

import asyncio
import json
import logging
import re
from collections.abc import Awaitable, Callable
from contextvars import ContextVar
from datetime import UTC, datetime
from typing import Any

from pydantic import BaseModel, ValidationError

from my_claude.core.auth import LOCAL_ADMIN, UserIdentity
from my_claude.core.bus.envelope import (
    INTERNAL_ERROR,
    INVALID_REQUEST,
    METHOD_NOT_FOUND,
    PARSE_ERROR,
    UNAUTHORIZED,
    HandlerError,
    JsonRpcError,
    JsonRpcRequest,
    JsonRpcSuccess,
    make_error,
)
from my_claude.core.trace.record import TraceRecord
from my_claude.core.trace.writer import TraceWriter
from my_claude.core.transport.ipc_broadcaster import IpcEventBroadcaster

logger = logging.getLogger(__name__)

type CommandHandler = Callable[[dict[str, Any]], Awaitable[Any]]

# 每个连接处理协程中，当前正在处理的 writer（供 handler 读取连接上下文）
_writer_var: ContextVar[asyncio.StreamWriter] = ContextVar("_writer_var")
# 每个连接处理协程中，当前已认证的用户身份
_user_var: ContextVar[UserIdentity] = ContextVar("_user_var", default=LOCAL_ADMIN)

_PUBLIC_METHODS: frozenset[str] = frozenset({"core.ping", "auth.login"})
_SENSITIVE_KEYS: frozenset[str] = frozenset(
    {"token", "password", "secret", "api_key", "apikey", "authorization", "cookie"}
)
_SECRET_VALUE_RE = re.compile(
    r"(myclaude_tk_[0-9a-fA-F]+|sk-ant-[A-Za-z0-9_-]+|"
    r"(?:ANTHROPIC_API_KEY|MYCLAUDE_TOKEN|API_KEY|PASSWORD|SECRET)\s*=\s*\S+)"
)


def _now() -> str:
    return datetime.now(UTC).isoformat()


# 返回当前 handler 调用所属连接的 StreamWriter
def get_connection_writer() -> asyncio.StreamWriter:
    return _writer_var.get()


# 返回当前 handler 调用所属连接的已认证用户身份
def get_connection_user() -> UserIdentity:
    return _user_var.get()


# 对任意嵌套数据结构中的敏感键名与密钥模式执行脱敏，避免落盘到 trace/日志
def redact_payload(value: Any) -> Any:
    if isinstance(value, dict):
        redacted: dict[str, Any] = {}
        for k, v in value.items():
            key_str = str(k)
            if key_str.lower() in _SENSITIVE_KEYS:
                redacted[key_str] = "[REDACTED]"
            else:
                redacted[key_str] = redact_payload(v)
        return redacted
    if isinstance(value, list):
        return [redact_payload(item) for item in value]
    if isinstance(value, str):
        return _SECRET_VALUE_RE.sub("[REDACTED]", value)
    return value


# 按方法名对即将写入 trace 的命令参数进行脱敏
def redact_command_params(method: str, params: dict[str, Any]) -> dict[str, Any]:
    if method == "auth.login":
        return {"token": "[REDACTED]"}
    result = redact_payload(params)
    return result if isinstance(result, dict) else {}

_MAX_LINE_BYTES = 64 * 1024 * 1024  # 64 MB per frame，兼容 MCP 大文件工具结果


class SocketServer:
    def __init__(
        self,
        host: str,
        port: int,
        broadcaster: IpcEventBroadcaster | None = None,
        trace: TraceWriter | None = None,
        *,
        auth_enabled: bool = False,
        on_disconnect: Callable[[asyncio.StreamWriter, UserIdentity | None], None] | None = None,
    ) -> None:
        self._host = host
        self._port = port
        self._handlers: dict[str, CommandHandler] = {}
        self._server: asyncio.AbstractServer | None = None
        self._broadcaster = broadcaster
        self._trace = trace
        self._auth_enabled = auth_enabled
        self._on_disconnect = on_disconnect
        self._active_writers: set[asyncio.StreamWriter] = set()
        self._connection_users: dict[asyncio.StreamWriter, UserIdentity] = {}

    # 为指定连接绑定已认证的用户身份
    def set_connection_user(self, writer: asyncio.StreamWriter, identity: UserIdentity) -> None:
        self._connection_users[writer] = identity

    # 查询指定连接已认证的用户身份（未认证返回 None）
    def get_authenticated_user(self, writer: asyncio.StreamWriter) -> UserIdentity | None:
        return self._connection_users.get(writer)

    # 判断指定用户是否仍存在其他已认证活跃连接
    def has_active_user(
        self,
        user_id: str,
        *,
        exclude_writer: asyncio.StreamWriter | None = None,
    ) -> bool:
        return any(
            w is not exclude_writer and ident.user_id == user_id
            for w, ident in self._connection_users.items()
        )

    # 注册一个方法名对应的命令处理函数
    def register(self, method: str, handler: CommandHandler) -> None:
        self._handlers[method] = handler

    # 启动 TCP 服务器；若端口已被占用则退出进程
    async def start(self) -> str:
        try:
            _r, w = await asyncio.open_connection(self._host, self._port)
            w.close()
            await w.wait_closed()
            raise SystemExit(f"core already running at {self._host}:{self._port}")
        except (ConnectionRefusedError, OSError):
            pass

        self._server = await asyncio.start_server(
            self._handle_connection,
            host=self._host,
            port=self._port,
            limit=_MAX_LINE_BYTES,
        )
        return f"{self._host}:{self._port}"

    # 关闭服务器：先断开所有活跃连接，再等待服务器完全关闭（最多 2 秒）
    async def stop(self) -> None:
        if self._server is None:
            return
        for writer in list(self._active_writers):
            try:
                writer.close()
            except Exception:
                pass
        self._server.close()
        try:
            await asyncio.wait_for(self._server.wait_closed(), timeout=2.0)
        except (TimeoutError, asyncio.CancelledError):
            pass

    # 处理单个客户端连接，完成后关闭写流
    async def _handle_connection(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
    ) -> None:
        peer = writer.get_extra_info("peername", "<unknown>")
        logger.debug("client connected: %s", peer)
        self._active_writers.add(writer)
        try:
            await self._read_loop(reader, writer)
        finally:
            self._active_writers.discard(writer)
            identity = self._connection_users.pop(writer, None)
            if self._on_disconnect is not None:
                try:
                    self._on_disconnect(writer, identity)
                except Exception:
                    logger.exception("on_disconnect callback failed")
            if self._broadcaster is not None:
                self._broadcaster.unsubscribe(writer)
            try:
                writer.close()
            except Exception:
                pass
            logger.debug("client disconnected: %s", peer)

    # 持续读取换行分隔的 JSON 行并逐行分发处理
    async def _read_loop(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
    ) -> None:
        while True:
            try:
                line = await reader.readline()
            except asyncio.LimitOverrunError:
                await self._send(writer, make_error(None, INVALID_REQUEST, "Request too large"))
                return

            if not line:
                return

            # 每条命令独立作为 task 执行，避免长时间运行的 handler（如 session.send_message）
            # 阻塞读循环，使 permission.respond 等并发命令能被及时处理
            asyncio.create_task(self._handle_line(line, writer))

    # 解析单行 JSON-RPC 请求并调用对应 handler，将结果或错误写回客户端
    async def _handle_line(self, line: bytes, writer: asyncio.StreamWriter) -> None:
        try:
            raw: Any = json.loads(line)
        except json.JSONDecodeError as e:
            await self._send(writer, make_error(None, PARSE_ERROR, f"Parse error: {e}"))
            return

        try:
            req = JsonRpcRequest.model_validate(raw)
        except ValidationError as e:
            await self._send(writer, make_error(None, INVALID_REQUEST, "Invalid Request", str(e)))
            return

        if self._trace is not None:
            client_id = str(writer.get_extra_info("peername", "<unknown>"))
            safe_params = redact_command_params(req.method, req.params)
            self._trace.emit(
                TraceRecord(
                    ts=_now(),
                    direction="CLIENT→CORE",
                    layer="ipc",
                    kind="command",
                    client_id=client_id,
                    data={"method": req.method, "id": req.id, "params": safe_params},
                )
            )

        handler = self._handlers.get(req.method)
        if handler is None:
            await self._send(
                writer,
                make_error(req.id, METHOD_NOT_FOUND, f"Method not found: {req.method}"),
            )
            return

        if self._auth_enabled and req.method not in _PUBLIC_METHODS:
            identity = self._connection_users.get(writer)
            if identity is None:
                await self._send(
                    writer,
                    make_error(req.id, UNAUTHORIZED, "Authentication required"),
                )
                return
        else:
            identity = self._connection_users.get(writer, LOCAL_ADMIN)

        _writer_var.set(writer)
        _user_var.set(identity)
        try:
            result = await handler(req.params)
        except HandlerError as e:
            await self._send(writer, make_error(req.id, e.code, str(e), e.data))
            return
        except ValidationError as e:
            await self._send(
                writer,
                make_error(req.id, INVALID_REQUEST, "Invalid params", str(e)),
            )
            return
        except Exception as e:
            logger.exception("handler %s raised: %s", req.method, e)
            await self._send(writer, make_error(req.id, INTERNAL_ERROR, "Internal error"))
            return

        result_data: Any = result.model_dump() if isinstance(result, BaseModel) else result
        try:
            await self._send(writer, JsonRpcSuccess(id=req.id, result=result_data))
        except (ConnectionResetError, BrokenPipeError, OSError):
            logger.debug("client disconnected before response for %s", req.method)

    # 将 pydantic 消息序列化为 JSON 行并写入流，随后刷新缓冲区
    async def _send(self, writer: asyncio.StreamWriter, msg: BaseModel) -> None:
        writer.write(msg.model_dump_json().encode() + b"\n")
        await writer.drain()
        if self._trace is not None:
            kind = "error" if isinstance(msg, JsonRpcError) else "response"
            client_id = str(writer.get_extra_info("peername", "<unknown>"))
            self._trace.emit(
                TraceRecord(
                    ts=_now(),
                    direction="CORE→CLIENT",
                    layer="ipc",
                    kind=kind,
                    client_id=client_id,
                    data=redact_payload(msg.model_dump()),
                )
            )
