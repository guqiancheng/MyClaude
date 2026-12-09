from __future__ import annotations

from pathlib import Path

from pydantic import BaseModel, ConfigDict

from my_claude.core.tools.base import BaseTool, ToolResult
from my_claude.core.tools.sandbox import resolve_in_workspace

_MAX_BYTES = 1 * 1024 * 1024  # 1 MB


class WriteFileParams(BaseModel):
    model_config = ConfigDict(extra="ignore")
    path: str
    content: str


class WriteFileTool(BaseTool):
    params_model = WriteFileParams
    name = "write_file"
    description = (
        "Write text content to a file, creating it (and any parent directories) if it "
        "does not exist, or overwriting it if it does. "
        "Path must be relative to the current working directory. "
        "Content size is limited to 1 MB."
    )
    input_schema: dict[str, object] = {
        "type": "object",
        "properties": {
            "path": {
                "type": "string",
                "description": "Relative path to the file (relative to current working directory).",
            },
            "content": {
                "type": "string",
                "description": "Text content to write.",
            },
        },
        "required": ["path", "content"],
    }

    # 初始化文件写入工具；设置 workspace_root 后强制限定在工作区内写入
    def __init__(
        self,
        workspace_root: Path | None = None,
        *,
        allow_absolute_inside: bool = False,
    ) -> None:
        self._workspace_root = workspace_root
        self._allow_absolute_inside = allow_absolute_inside

    # 写入文件内容；超 1MB 拒绝；校验工作区与父目录边界；自动创建父目录
    async def invoke(self, params: dict[str, object]) -> ToolResult:
        p = WriteFileParams.model_validate(params)
        path_str = p.path
        content = p.content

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

        encoded = content.encode("utf-8")
        if len(encoded) > _MAX_BYTES:
            return ToolResult(
                content=f"content too large: {len(encoded)} bytes (limit 1 MB)",
                is_error=True,
                error_type="runtime_error",
            )

        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")

        return ToolResult(content=f"wrote {len(encoded)} bytes to {path_str}")
