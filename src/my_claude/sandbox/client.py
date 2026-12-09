from __future__ import annotations

from pathlib import Path

import httpx

from my_claude.core.tools.base import ToolResult


class DisabledBashExecutor:
    # 禁用 bash 执行器：用于在未启用独立 OS 沙箱的多租户环境中彻底关闭 shell 执行能力
    async def execute(
        self,
        command: str,
        *,
        timeout: int,
        user_id: str,
        workspace_root: Path | None,
    ) -> ToolResult:
        _ = (command, timeout, user_id, workspace_root)
        return ToolResult(
            content="bash tool is disabled by server sandbox policy",
            is_error=True,
            error_type="permission_denied",
        )


class RemoteSandboxExecutor:
    # 远端沙箱执行器：将用户 shell 命令通过内网 HTTP 转发至独立的 myclaude-sandbox 容器执行
    def __init__(self, base_url: str, *, token: str = "") -> None:
        self._base_url = base_url.rstrip("/")
        self._token = token

    # 发送 POST /exec 到独立沙箱服务并还原 ToolResult
    async def execute(
        self,
        command: str,
        *,
        timeout: int,
        user_id: str,
        workspace_root: Path | None,
    ) -> ToolResult:
        _ = workspace_root
        headers: dict[str, str] = {}
        if self._token:
            headers["X-Sandbox-Token"] = self._token
        payload = {"user_id": user_id, "command": command, "timeout": timeout}
        try:
            async with httpx.AsyncClient(timeout=float(timeout) + 10.0) as client:
                resp = await client.post(f"{self._base_url}/exec", json=payload, headers=headers)
        except httpx.HTTPError as exc:
            return ToolResult(
                content=f"sandbox unreachable: {exc}",
                is_error=True,
                error_type="runtime_error",
            )

        if resp.status_code != 200:
            return ToolResult(
                content=f"sandbox rejected request (status={resp.status_code}): {resp.text[:300]}",
                is_error=True,
                error_type="runtime_error",
            )

        data = resp.json()
        return ToolResult(
            content=str(data.get("content", "")),
            is_error=bool(data.get("is_error", False)),
            error_type=data.get("error_type"),
        )
