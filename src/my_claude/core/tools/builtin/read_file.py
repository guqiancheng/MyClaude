from __future__ import annotations

from pathlib import Path

from pydantic import BaseModel, ConfigDict

from my_claude.core.tools.base import BaseTool, ToolResult
from my_claude.core.tools.sandbox import resolve_in_workspace

_MAX_BYTES = 512 * 1024  # 512 KB


class ReadFileParams(BaseModel):
    model_config = ConfigDict(extra="ignore")
    path: str


class ReadFileTool(BaseTool):
    params_model = ReadFileParams
    name = "read_file"
    description = (
        "Read the text content of a file. "
        "Path must be relative to the current working directory. "
        "Files larger than 512 KB are truncated."
    )
    input_schema: dict[str, object] = {
        "type": "object",
        "properties": {
            "path": {
                "type": "string",
                "description": "Relative path to the file (relative to current working directory).",
            }
        },
        "required": ["path"],
    }

    # 初始化文件读取工具；设置 workspace_root 后强制限定在工作区内读取
    def __init__(
        self,
        workspace_root: Path | None = None,
        *,
        allow_absolute_inside: bool = False,
    ) -> None:
        self._workspace_root = workspace_root
        self._allow_absolute_inside = allow_absolute_inside

    # 读取文件内容；超 512KB 截断；校验工作区边界防路径/软链接穿越
    async def invoke(self, params: dict[str, object]) -> ToolResult:
        path_str = ReadFileParams.model_validate(params).path

        if self._workspace_root is not None:
            path = resolve_in_workspace(
                self._workspace_root,
                path_str,
                allow_absolute_inside=self._allow_absolute_inside,
            )
        else:
            if ".." in Path(path_str).parts:
                raise PermissionError(f"path traversal not allowed: {path_str}")
            path = Path(path_str)
        raw = path.read_bytes()  # raises FileNotFoundError if absent
        truncated = len(raw) > _MAX_BYTES
        text = raw[:_MAX_BYTES].decode("utf-8", errors="replace")
        if truncated:
            text += "\n[truncated]"

        return ToolResult(content=text)
