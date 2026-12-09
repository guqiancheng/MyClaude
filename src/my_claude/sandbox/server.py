from __future__ import annotations

import asyncio
import hmac
import json
import logging
import os
from pathlib import Path
from typing import Any

from my_claude.core.app import _install_signal_handlers
from my_claude.sandbox.runner import SandboxRunner

logger = logging.getLogger(__name__)

_MAX_BODY_BYTES = 1 * 1024 * 1024  # 1 MB


class SandboxHttpServer:
    # 极简零外部依赖异步 HTTP 沙箱服务：暴露 /healthz 与带共享密钥鉴权的 POST /exec
    def __init__(
        self,
        host: str,
        port: int,
        runner: SandboxRunner,
        *,
        token: str = "",
    ) -> None:
        self._host = host
        self._port = port
        self._runner = runner
        self._token = token
        self._server: asyncio.AbstractServer | None = None

    # 启动沙箱 HTTP 监听并返回实际绑定端口
    async def start(self) -> int:
        self._server = await asyncio.start_server(self._handle, self._host, self._port)
        sockets = self._server.sockets
        if sockets:
            return int(sockets[0].getsockname()[1])
        return self._port

    # 停止沙箱 HTTP 监听
    async def stop(self) -> None:
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()

    # 处理单次 HTTP/1.1 请求（短连接），分发到 /healthz 或 /exec
    async def _handle(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
    ) -> None:
        try:
            req_line = await asyncio.wait_for(reader.readline(), timeout=10.0)
            if not req_line:
                return
            parts = req_line.decode("ascii", errors="replace").strip().split(" ")
            if len(parts) < 2:
                await self._write_json(writer, 400, {"error": "malformed request"})
                return
            method, path = parts[0].upper(), parts[1].split("?", 1)[0]

            headers: dict[str, str] = {}
            while True:
                hline = await asyncio.wait_for(reader.readline(), timeout=10.0)
                if not hline or hline in (b"\r\n", b"\n"):
                    break
                k, sep, v = hline.decode("latin1").partition(":")
                if sep:
                    headers[k.strip().lower()] = v.strip()

            if method == "GET" and path == "/healthz":
                await self._write_json(
                    writer,
                    200,
                    {"ok": True, "bwrap": self._runner.bwrap_available},
                )
                return

            if method != "POST" or path != "/exec":
                await self._write_json(writer, 404, {"error": "not found"})
                return

            if self._token:
                provided = headers.get("x-sandbox-token", "")
                if not hmac.compare_digest(
                    provided.encode("utf-8"),
                    self._token.encode("utf-8"),
                ):
                    await self._write_json(writer, 401, {"error": "unauthorized"})
                    return

            try:
                content_len = int(headers.get("content-length", "0"))
            except ValueError:
                await self._write_json(writer, 400, {"error": "invalid content-length"})
                return
            if content_len <= 0 or content_len > _MAX_BODY_BYTES:
                await self._write_json(writer, 413, {"error": "payload size out of range"})
                return

            body = await asyncio.wait_for(reader.readexactly(content_len), timeout=10.0)
            try:
                payload: dict[str, Any] = json.loads(body.decode("utf-8"))
            except json.JSONDecodeError:
                await self._write_json(writer, 400, {"error": "invalid json"})
                return

            user_id = str(payload.get("user_id", ""))
            command = str(payload.get("command", ""))
            timeout_raw = payload.get("timeout", 60)
            try:
                timeout = max(1, min(120, int(timeout_raw)))
            except (TypeError, ValueError):
                await self._write_json(writer, 400, {"error": "invalid timeout"})
                return

            if not user_id or not command:
                await self._write_json(writer, 400, {"error": "user_id and command required"})
                return

            result = await self._runner.run(user_id=user_id, command=command, timeout=timeout)
            await self._write_json(
                writer,
                200,
                {
                    "content": result.content,
                    "is_error": result.is_error,
                    "error_type": result.error_type,
                },
            )
        except Exception:
            logger.exception("sandbox request failed")
            try:
                await self._write_json(writer, 500, {"error": "internal error"})
            except Exception:
                pass
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass

    # 写出标准 HTTP/1.1 JSON 响应
    @staticmethod
    async def _write_json(
        writer: asyncio.StreamWriter,
        status: int,
        payload: dict[str, Any],
    ) -> None:
        reasons = {
            200: "OK",
            400: "Bad Request",
            401: "Unauthorized",
            404: "Not Found",
            413: "Payload Too Large",
            500: "Internal Server Error",
        }
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        head = (
            f"HTTP/1.1 {status} {reasons.get(status, 'Error')}\r\n"
            f"Content-Type: application/json; charset=utf-8\r\n"
            f"Content-Length: {len(body)}\r\n"
            f"Connection: close\r\n\r\n"
        ).encode("ascii")
        writer.write(head + body)
        await writer.drain()


# 独立沙箱服务异步入口
async def _serve() -> None:
    logging.basicConfig(level=os.environ.get("MYCLAUDE_LOG_LEVEL", "INFO").upper())
    host = os.environ.get("MYCLAUDE_SANDBOX_HOST", "0.0.0.0")
    port = int(os.environ.get("MYCLAUDE_SANDBOX_PORT", "7438"))
    workspaces = Path(os.environ.get("MYCLAUDE_WORKSPACES_DIR", "/workspaces"))
    token = os.environ.get("MYCLAUDE_SANDBOX_TOKEN", "")
    allow_network = os.environ.get("MYCLAUDE_SANDBOX_ALLOW_NETWORK", "false").lower() in (
        "1",
        "true",
        "yes",
    )
    require_bwrap = os.environ.get("MYCLAUDE_SANDBOX_REQUIRE_BWRAP", "true").lower() not in (
        "0",
        "false",
        "no",
    )

    runner = SandboxRunner(
        workspaces,
        allow_network=allow_network,
        require_bwrap=require_bwrap,
    )
    server = SandboxHttpServer(host, port, runner, token=token)
    bound_port = await server.start()
    logger.info(
        "myclaude-sandbox listening on %s:%d workspaces=%s bwrap=%s require_bwrap=%s",
        host,
        bound_port,
        workspaces,
        runner.bwrap_available,
        require_bwrap,
    )
    shutdown = asyncio.Event()
    _install_signal_handlers(shutdown)
    await shutdown.wait()
    await server.stop()


# myclaude-sandbox 命令行入口
def main() -> None:
    asyncio.run(_serve())
