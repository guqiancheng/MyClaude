from __future__ import annotations

import os
import stat
import tempfile
import time
from collections.abc import AsyncIterator
from pathlib import Path
from typing import Any
from urllib.parse import quote

from fastapi import HTTPException

from my_claude.core.tools.sandbox import resolve_in_workspace

_WINDOWS_RESERVED_NAMES: frozenset[str] = frozenset(
    {
        "CON",
        "PRN",
        "AUX",
        "NUL",
        *(f"COM{i}" for i in range(1, 10)),
        *(f"LPT{i}" for i in range(1, 10)),
    }
)
_CHUNK_SIZE = 64 * 1024


# 校验 Web 文件接口传入的相对路径，防控制字符、反斜杠、保留设备名与路径穿越
def validate_web_rel_path(raw_path: str, *, allow_empty: bool = False) -> str:
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in raw_path):
        raise HTTPException(status_code=400, detail="control characters not allowed in path")
    if "\\" in raw_path:
        raise HTTPException(status_code=400, detail="backslash is not allowed in path")
    if os.name == "nt" and ":" in raw_path:
        raise HTTPException(status_code=400, detail="colon is not allowed in path")

    normalized = raw_path.strip("/") if allow_empty and raw_path == "" else raw_path
    if not normalized:
        if allow_empty:
            return ""
        raise HTTPException(status_code=400, detail="path must not be empty")
    if normalized.startswith("/") or normalized.endswith("/"):
        raise HTTPException(status_code=400, detail="invalid leading or trailing slash")

    segments = normalized.split("/")
    for seg in segments:
        if not seg or seg in (".", ".."):
            raise HTTPException(status_code=400, detail="invalid path segment")
        if seg.endswith((".", " ")):
            raise HTTPException(status_code=400, detail="path segment cannot end with dot or space")
        stem = seg.split(".", 1)[0].upper()
        if stem in _WINDOWS_RESERVED_NAMES:
            raise HTTPException(status_code=400, detail="reserved device filename is not allowed")
    return normalized


# 逐级检查工作区相对路径上是否存在已存在的符号链接，防止目录遍历或 TOCTOU
def ensure_no_symlink_components(ws_root: Path, rel_path: str) -> None:
    if not rel_path:
        return
    cur = ws_root
    for seg in rel_path.split("/"):
        cur = cur / seg
        try:
            st = os.lstat(cur)
        except FileNotFoundError:
            break
        except OSError as exc:
            raise HTTPException(status_code=400, detail="invalid filename for filesystem") from exc
        if stat.S_ISLNK(st.st_mode):
            raise HTTPException(status_code=403, detail="symbolic link is not allowed")


# 安全解析工作区内目标路径，结合 sandbox 校验与符号链接检查
def resolve_safe_web_path(ws_root: Path, rel_path: str, *, allow_empty: bool = False) -> Path:
    cleaned = validate_web_rel_path(rel_path, allow_empty=allow_empty)
    if not cleaned:
        return ws_root
    try:
        target = resolve_in_workspace(ws_root, cleaned, allow_absolute_inside=False)
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    ensure_no_symlink_components(ws_root, cleaned)
    return target


# 构造 RFC 5987 兼容且防头注入的 Content-Disposition: attachment 响应头
def build_content_disposition(filename: str) -> str:
    clean_name = "".join(ch for ch in filename if ord(ch) >= 32 and ord(ch) != 127)
    ascii_fallback = "".join(
        ch if 32 <= ord(ch) < 127 and ch not in {'"', "\\", ";"} else "_" for ch in clean_name
    ) or "download"
    encoded = quote(clean_name or "download", safe="")
    return f'attachment; filename="{ascii_fallback}"; filename*=UTF-8\'\'{encoded}'


# 单层列出用户工作区目录内容，跳过全部符号链接以防跨租户文件名泄露
def list_workspace_dir(
    ws_root: Path,
    rel_dir: str = "",
    *,
    max_entries: int = 500,
) -> dict[str, Any]:
    cleaned = validate_web_rel_path(rel_dir, allow_empty=True)
    target_dir = resolve_safe_web_path(ws_root, cleaned, allow_empty=True)
    if not target_dir.exists():
        raise HTTPException(status_code=404, detail="directory not found")
    try:
        dir_stat = os.lstat(target_dir)
    except OSError as exc:
        raise HTTPException(status_code=404, detail="directory not found") from exc
    if stat.S_ISLNK(dir_stat.st_mode):
        raise HTTPException(status_code=403, detail="symbolic link is not allowed")
    if not stat.S_ISDIR(dir_stat.st_mode):
        raise HTTPException(status_code=400, detail="path is not a directory")

    entries: list[dict[str, Any]] = []
    prefix = f"{cleaned}/" if cleaned else ""
    with os.scandir(target_dir) as it:
        for entry in it:
            try:
                if entry.is_symlink():
                    continue
                st = entry.stat(follow_symlinks=False)
            except OSError:
                continue
            is_dir = stat.S_ISDIR(st.st_mode)
            is_reg = stat.S_ISREG(st.st_mode)
            if not is_dir and not is_reg:
                continue
            entries.append(
                {
                    "name": entry.name,
                    "path": f"{prefix}{entry.name}",
                    "is_dir": is_dir,
                    "size": 0 if is_dir else int(st.st_size),
                    "mtime": float(st.st_mtime),
                }
            )

    entries.sort(key=lambda item: (not bool(item["is_dir"]), str(item["name"]).lower()))
    truncated = len(entries) > max_entries
    if truncated:
        entries = entries[:max_entries]
    return {"dir": cleaned, "entries": entries, "truncated": truncated}


# 非递归遍历统计用户工作区已有普通文件数和总字节数，跳过全部符号链接
def measure_workspace_usage(ws_root: Path) -> tuple[int, int]:
    total_files = 0
    total_bytes = 0
    stack: list[Path] = [ws_root]
    while stack:
        cur = stack.pop()
        try:
            with os.scandir(cur) as it:
                for entry in it:
                    try:
                        if entry.is_symlink():
                            continue
                        st = entry.stat(follow_symlinks=False)
                    except OSError:
                        continue
                    if stat.S_ISDIR(st.st_mode):
                        stack.append(Path(entry.path))
                    elif stat.S_ISREG(st.st_mode):
                        total_files += 1
                        total_bytes += int(st.st_size)
        except OSError:
            continue
    return total_files, total_bytes


# 流式接收上传并原子落盘到目标同目录临时文件，严格校验配额与单文件体积上限
async def stream_upload_to_workspace(
    ws_root: Path,
    rel_path: str,
    chunks: AsyncIterator[bytes],
    *,
    content_length: int | None,
    max_upload_bytes: int,
    max_user_files: int,
    max_user_bytes: int,
) -> dict[str, Any]:
    cleaned = validate_web_rel_path(rel_path, allow_empty=False)
    target = resolve_safe_web_path(ws_root, cleaned, allow_empty=False)

    existing_size = 0
    target_exists = False
    try:
        st = os.lstat(target)
        if stat.S_ISLNK(st.st_mode):
            raise HTTPException(status_code=403, detail="symbolic link is not allowed")
        if stat.S_ISDIR(st.st_mode):
            raise HTTPException(status_code=400, detail="target path is a directory")
        existing_size = int(st.st_size)
        target_exists = True
    except FileNotFoundError:
        pass
    except OSError as exc:
        raise HTTPException(status_code=400, detail="invalid filename for filesystem") from exc

    if content_length is not None and content_length > max_upload_bytes:
        raise HTTPException(
            status_code=413,
            detail=f"file exceeds max upload size ({max_upload_bytes} bytes)",
        )

    cur_files, cur_bytes = measure_workspace_usage(ws_root)
    base_files = cur_files - (1 if target_exists else 0)
    base_bytes = max(0, cur_bytes - existing_size)
    if base_files + 1 > max_user_files:
        raise HTTPException(
            status_code=413,
            detail=f"workspace file count quota exceeded ({max_user_files})",
        )
    if content_length is not None and base_bytes + content_length > max_user_bytes:
        raise HTTPException(
            status_code=413,
            detail=f"workspace storage quota exceeded ({max_user_bytes} bytes)",
        )

    try:
        target.parent.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        raise HTTPException(status_code=400, detail="invalid parent path") from exc
    ensure_no_symlink_components(ws_root, cleaned)

    fd, tmp_str = tempfile.mkstemp(prefix=".myclaude-part-", dir=str(target.parent))
    tmp_path = Path(tmp_str)
    written = 0
    replaced = False
    try:
        with os.fdopen(fd, "wb") as fp:
            async for chunk in chunks:
                if not chunk:
                    continue
                written += len(chunk)
                if written > max_upload_bytes:
                    raise HTTPException(
                        status_code=413,
                        detail=f"file exceeds max upload size ({max_upload_bytes} bytes)",
                    )
                if base_bytes + written > max_user_bytes:
                    raise HTTPException(
                        status_code=413,
                        detail=f"workspace storage quota exceeded ({max_user_bytes} bytes)",
                    )
                fp.write(chunk)
            fp.flush()

        for attempt in range(3):
            try:
                os.replace(tmp_path, target)
                replaced = True
                break
            except PermissionError as exc:
                if attempt == 2:
                    raise HTTPException(
                        status_code=409,
                        detail="target file is currently in use",
                    ) from exc
                time.sleep(0.05)
    finally:
        if not replaced:
            tmp_path.unlink(missing_ok=True)

    return {"ok": True, "path": cleaned, "size": written}


# 安全打开待下载文件，POSIX 下通过 O_NOFOLLOW 消除检查到打开之间的软链接竞态
def open_download_file(ws_root: Path, rel_path: str) -> tuple[str, int, Any]:
    cleaned = validate_web_rel_path(rel_path, allow_empty=False)
    target = resolve_safe_web_path(ws_root, cleaned, allow_empty=False)
    try:
        st = os.lstat(target)
    except FileNotFoundError as exc:
        raise HTTPException(status_code=404, detail="file not found") from exc

    if stat.S_ISLNK(st.st_mode):
        raise HTTPException(status_code=403, detail="symbolic link is not allowed")
    if stat.S_ISDIR(st.st_mode):
        raise HTTPException(status_code=400, detail="cannot download a directory")
    if not stat.S_ISREG(st.st_mode):
        raise HTTPException(status_code=403, detail="not a regular file")

    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
    try:
        fd = os.open(str(target), flags)
    except OSError as exc:
        raise HTTPException(status_code=403, detail="cannot open file safely") from exc

    fp = os.fdopen(fd, "rb")
    try:
        opened_stat = os.fstat(fp.fileno())
        if not stat.S_ISREG(opened_stat.st_mode):
            raise HTTPException(status_code=403, detail="not a regular file")
        return target.name, int(opened_stat.st_size), fp
    except Exception:
        fp.close()
        raise


# 分块异步读取已打开文件并在结束或取消时关闭句柄
async def iter_file_and_close(fp: Any) -> AsyncIterator[bytes]:
    try:
        while True:
            chunk = fp.read(_CHUNK_SIZE)
            if not chunk:
                break
            yield chunk
    finally:
        fp.close()


# 安全删除用户工作区内单个普通文件，拒绝目录、符号链接与路径穿越
def delete_workspace_file(ws_root: Path, rel_path: str) -> dict[str, Any]:
    cleaned = validate_web_rel_path(rel_path, allow_empty=False)
    target = resolve_safe_web_path(ws_root, cleaned, allow_empty=False)
    try:
        st = os.lstat(target)
    except FileNotFoundError as exc:
        raise HTTPException(status_code=404, detail="file not found") from exc

    if stat.S_ISLNK(st.st_mode):
        raise HTTPException(status_code=403, detail="symbolic link is not allowed")
    if stat.S_ISDIR(st.st_mode):
        raise HTTPException(status_code=400, detail="cannot delete a directory")
    if not stat.S_ISREG(st.st_mode):
        raise HTTPException(status_code=403, detail="not a regular file")

    try:
        target.unlink()
    except FileNotFoundError as exc:
        raise HTTPException(status_code=404, detail="file not found") from exc
    except PermissionError as exc:
        raise HTTPException(status_code=409, detail="target file is currently in use") from exc

    return {"ok": True, "deleted": cleaned}
