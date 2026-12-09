from __future__ import annotations

import asyncio
import json
import logging
import os
from collections.abc import Awaitable, Callable
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import uvicorn
from fastapi import FastAPI, Request, Response, WebSocket, WebSocketDisconnect
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

from my_claude.core.transport.socket_client import IpcError, SocketClient

logger = logging.getLogger(__name__)

_STATIC_DIR = Path(__file__).parent / "static"

_ALLOWED_RPC_METHODS: frozenset[str] = frozenset(
    {
        "core.ping",
        "auth.login",
        "session.create",
        "session.list",
        "session.get_history",
        "session.send_message",
        "session.compact",
        "session.close",
        "event.subscribe",
        "permission.respond",
    }
)

_CSP_HEADER = (
    "default-src 'self'; "
    "script-src 'self'; "
    "style-src 'self' 'unsafe-inline'; "
    "connect-src 'self' ws: wss:; "
    "img-src 'self' data:; "
    "object-src 'none'; "
    "frame-ancestors 'none'; "
    "base-uri 'self'"
)


# 校验 WebSocket 握手请求的 Origin 是否在允许白名单内（防跨站 WebSocket 劫持）
def is_origin_allowed(
    origin: str | None,
    host_header: str | None,
    allowed_origins: set[str] | None = None,
) -> bool:
    if not origin:
        return False
    if allowed_origins:
        return origin in allowed_origins
    if not host_header:
        return False
    parsed = urlparse(origin)
    if parsed.scheme not in ("http", "https"):
        return False
    return parsed.netloc.lower() == host_header.lower()


# 提取真实浏览器客户端 IP：仅在可信反代模式下信任由 Caddy 覆写的 X-Real-IP，忽略可伪造的 XFF
def extract_client_ip(websocket: WebSocket, *, trust_proxy_headers: bool = False) -> str:
    if trust_proxy_headers:
        real_ip = websocket.headers.get("x-real-ip", "").strip()
        if real_ip:
            return real_ip
    if websocket.client is not None and websocket.client.host:
        return str(websocket.client.host)
    return "unknown"


# 创建安全加固的 FastAPI Web 接入网关（独立 SocketClient、CSP、Origin 校验与 /healthz+/readyz）
def create_web_app(
    *,
    core_host: str = "127.0.0.1",
    core_port: int = 7437,
    allowed_origins: set[str] | None = None,
    max_queue_size: int = 500,
    heartbeat_s: float = 25.0,
    trust_proxy_headers: bool = False,
    gateway_secret: str = "",
) -> FastAPI:
    app = FastAPI(title="MyClaude Web Gateway", docs_url=None, redoc_url=None)

    # 为全部 HTTP 响应注入防 XSS/点击劫持安全响应头
    @app.middleware("http")
    async def _security_headers(
        request: Request,
        call_next: Callable[[Request], Awaitable[Response]],
    ) -> Response:
        response = await call_next(request)
        response.headers["Content-Security-Policy"] = _CSP_HEADER
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "no-referrer"
        return response

    app.mount("/static", StaticFiles(directory=str(_STATIC_DIR)), name="static")

    # 返回单页聊天前端
    @app.get("/")
    async def _index() -> FileResponse:
        return FileResponse(_STATIC_DIR / "index.html")

    # Web 网关自身存活探针
    @app.get("/healthz")
    async def _healthz() -> dict[str, Any]:
        return {"ok": True, "service": "myclaude-web"}

    # 就绪探针：真实连接并 ping 后台 myclaude-core 守护进程
    @app.get("/readyz")
    async def _readyz() -> JSONResponse:
        client = SocketClient(core_host, core_port)
        loop_task: asyncio.Task[None] | None = None
        try:
            await asyncio.wait_for(client.connect(), timeout=2.0)
            loop_task = asyncio.create_task(client.run_event_loop())
            pong = await asyncio.wait_for(
                client.send_command("core.ping", {"client": "myclaude-web/readyz"}),
                timeout=2.0,
            )
            return JSONResponse({"ok": True, "core": pong}, status_code=200)
        except Exception as exc:
            return JSONResponse({"ok": False, "error": str(exc)}, status_code=503)
        finally:
            if loop_task is not None and not loop_task.done():
                loop_task.cancel()
            await client.close()

    # 浏览器 WebSocket 通道：每个连接独享一条 SocketClient，禁止 URL 传 token，校验 Origin
    @app.websocket("/ws")
    async def _ws_bridge(websocket: WebSocket) -> None:
        if "token" in websocket.query_params:
            await websocket.close(code=4400, reason="token must not be passed in URL")
            return

        origin = websocket.headers.get("origin")
        host = websocket.headers.get("host")
        if not is_origin_allowed(origin, host, allowed_origins):
            await websocket.close(code=4403, reason="origin not allowed")
            return

        await websocket.accept()
        real_client_ip = extract_client_ip(websocket, trust_proxy_headers=trust_proxy_headers)

        client = SocketClient(core_host, core_port)
        try:
            await asyncio.wait_for(client.connect(), timeout=5.0)
        except Exception as exc:
            await websocket.send_json(
                {"kind": "error", "code": -32099, "message": f"core unavailable: {exc}"}
            )
            await websocket.close(code=1011)
            return

        outbound: asyncio.Queue[dict[str, Any]] = asyncio.Queue(maxsize=max_queue_size)

        # 将后台推送事件入队，慢客户端队满时丢弃非关键 token 避免 OOM
        async def _on_event(event: dict[str, Any]) -> None:
            msg = {"kind": "event", "event": event}
            try:
                outbound.put_nowait(msg)
            except asyncio.QueueFull:
                if event.get("type") != "llm.token":
                    try:
                        outbound.get_nowait()
                        outbound.put_nowait(msg)
                    except (asyncio.QueueEmpty, asyncio.QueueFull):
                        pass

        client.on_event(_on_event)
        ipc_loop = asyncio.create_task(client.run_event_loop())

        # 持续将有界队列消息发送给浏览器并定期发心跳
        async def _sender() -> None:
            while True:
                try:
                    msg = await asyncio.wait_for(outbound.get(), timeout=heartbeat_s)
                    await websocket.send_json(msg)
                except TimeoutError:
                    await websocket.send_json({"kind": "ping"})

        sender_task = asyncio.create_task(_sender())
        in_flight: set[asyncio.Task[None]] = set()

        # 执行单条转发的 JSON-RPC 命令并将响应压入出站队列
        async def _dispatch_rpc(req_id: str, method: str, params: dict[str, Any]) -> None:
            try:
                result = await client.send_command(method, params)
                await outbound.put({"kind": "response", "id": req_id, "result": result})
            except IpcError as exc:
                await outbound.put(
                    {"kind": "error", "id": req_id, "code": exc.code, "message": str(exc)}
                )
            except Exception as exc:
                await outbound.put(
                    {"kind": "error", "id": req_id, "code": -32603, "message": str(exc)}
                )

        try:
            while True:
                raw_text = await websocket.receive_text()
                try:
                    frame = json.loads(raw_text)
                except json.JSONDecodeError:
                    await outbound.put(
                        {"kind": "error", "id": None, "code": -32700, "message": "invalid json"}
                    )
                    continue

                if not isinstance(frame, dict):
                    continue
                if frame.get("kind") == "pong":
                    continue

                req_id = str(frame.get("id", ""))
                method = str(frame.get("method", ""))
                params = frame.get("params")
                if not isinstance(params, dict):
                    params = {}

                if method not in _ALLOWED_RPC_METHODS:
                    await outbound.put(
                        {
                            "kind": "error",
                            "id": req_id,
                            "code": -32601,
                            "message": f"method not allowed: {method}",
                        }
                    )
                    continue

                if method == "auth.login":
                    # 强制覆盖浏览器传入的 client_ip，并附带可信网关密钥防止直连伪造
                    params = dict(params)
                    params["client_ip"] = real_client_ip
                    params["gateway_secret"] = gateway_secret

                task = asyncio.create_task(_dispatch_rpc(req_id, method, params))
                in_flight.add(task)
                task.add_done_callback(in_flight.discard)
        except WebSocketDisconnect:
            pass
        finally:
            for t in list(in_flight):
                t.cancel()
            sender_task.cancel()
            ipc_loop.cancel()
            await asyncio.gather(sender_task, ipc_loop, *in_flight, return_exceptions=True)
            await client.close()

    return app


# myclaude-web 命令行入口：读取环境变量并启动 Uvicorn 服务
def main() -> None:
    host = os.environ.get("MYCLAUDE_WEB_HOST", "0.0.0.0")
    port = int(os.environ.get("MYCLAUDE_WEB_PORT", "8080"))
    core_host = os.environ.get("MYCLAUDE_HOST", "127.0.0.1")
    core_port = int(os.environ.get("MYCLAUDE_PORT", "7437"))
    origins_raw = os.environ.get("MYCLAUDE_WEB_ALLOWED_ORIGINS", "")
    allowed = {o.strip() for o in origins_raw.split(",") if o.strip()} or None
    trust_proxy = os.environ.get("MYCLAUDE_WEB_TRUST_PROXY_HEADERS", "false").lower() in (
        "1",
        "true",
        "yes",
    )
    gateway_secret = os.environ.get("MYCLAUDE_TRUSTED_GATEWAY_SECRET", "")

    app = create_web_app(
        core_host=core_host,
        core_port=core_port,
        allowed_origins=allowed,
        trust_proxy_headers=trust_proxy,
        gateway_secret=gateway_secret,
    )
    log_level = os.environ.get("MYCLAUDE_LOG_LEVEL", "info").lower()
    uvicorn.run(app, host=host, port=port, log_level=log_level)
