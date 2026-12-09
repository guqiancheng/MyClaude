from __future__ import annotations

import json
import logging
import shutil
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from my_claude.core.session.model import Session

logger = logging.getLogger(__name__)

MessageContent = str | list[dict[str, Any]]


# 返回当前 UTC 时间的 ISO 8601 字符串
def _now() -> str:
    return datetime.now(UTC).isoformat()


class SessionStore:
    # 初始化 session 文件存储根目录
    def __init__(self, root: Path) -> None:
        self._root = root.expanduser()
        self._root.mkdir(parents=True, exist_ok=True)

    # 返回指定 session 的目录路径
    def session_dir(self, sid: str) -> Path:
        return self._root / sid

    # 返回指定 session 下的 runs 目录路径
    def runs_dir(self, sid: str) -> Path:
        return self.session_dir(sid) / "runs"

    # 检查指定 session 的 meta.json 是否存在
    def exists(self, sid: str) -> bool:
        return (self.session_dir(sid) / "meta.json").exists()

    # 扫描当前根目录下全部合法 session 的 meta，按 updated_at 降序排列
    def list_metas(self) -> list[Session]:
        sessions: list[Session] = []
        if not self._root.exists():
            return sessions
        for meta_path in self._root.glob("*/meta.json"):
            try:
                data = json.loads(meta_path.read_text(encoding="utf-8"))
                sessions.append(Session.from_dict(data))
            except Exception:
                logger.warning("skip unreadable session meta path=%s", meta_path)
        sessions.sort(key=lambda s: s.updated_at, reverse=True)
        return sessions

    # 将 session meta 写入 meta.json
    def write_meta(self, session: Session) -> None:
        path = self.session_dir(session.id)
        path.mkdir(parents=True, exist_ok=True)
        (path / "meta.json").write_text(
            json.dumps(session.to_dict(), ensure_ascii=False, indent=2) + "\n",
            encoding="utf-8",
        )

    # 从 meta.json 读取 session meta
    def read_meta(self, sid: str) -> Session:
        data = json.loads((self.session_dir(sid) / "meta.json").read_text(encoding="utf-8"))
        return Session.from_dict(data)

    # 追加一条 Anthropic API 消息到 thread.jsonl
    def append_message(
        self,
        sid: str,
        role: str,
        content: MessageContent,
        run_id: str | None = None,
    ) -> None:
        row: dict[str, Any] = {"ts": _now(), "role": role, "content": content}
        if run_id is not None:
            row["run_id"] = run_id
        path = self.session_dir(sid)
        path.mkdir(parents=True, exist_ok=True)
        with (path / "thread.jsonl").open("a", encoding="utf-8") as f:
            f.write(json.dumps(row, ensure_ascii=False) + "\n")

    # 批量追加一次 run 新产生的消息到 thread.jsonl
    def append_messages(
        self,
        sid: str,
        messages: list[dict[str, Any]],
        run_id: str,
    ) -> None:
        for msg in messages:
            self.append_message(
                sid,
                role=str(msg["role"]),
                content=msg["content"],
                run_id=run_id,
            )

    # 读取完整 thread 并返回可直接传给 Anthropic 的 messages
    def read_messages(self, sid: str) -> list[dict[str, Any]]:
        path = self.session_dir(sid) / "thread.jsonl"
        if not path.exists():
            return []

        messages: list[dict[str, Any]] = []
        for line_no, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
            if not line:
                continue
            try:
                row = json.loads(line)
            except json.JSONDecodeError:
                logger.warning("skip broken thread row sid=%s line=%s", sid, line_no)
                continue
            role = row.get("role")
            if role not in ("user", "assistant"):
                logger.warning(
                    "skip unknown thread role sid=%s line=%s role=%s",
                    sid,
                    line_no,
                    role,
                )
                continue
            messages.append({"role": role, "content": row.get("content", "")})

        messages = self._trim_orphan_tool_use(messages)
        from my_claude.core.compact.budget import truncate_tool_results
        return truncate_tool_results(messages)

    # 裁掉尾部未配对 tool_use 以及其后的消息，避免 Anthropic messages.invalid
    def _trim_orphan_tool_use(self, messages: list[dict[str, Any]]) -> list[dict[str, Any]]:
        pending: set[str] = set()
        last_balanced = 0
        for idx, msg in enumerate(messages, start=1):
            content = msg.get("content")
            if isinstance(content, list):
                if msg.get("role") == "assistant":
                    for block in content:
                        if block.get("type") == "tool_use":
                            pending.add(str(block.get("id", "")))
                elif msg.get("role") == "user":
                    for block in content:
                        if block.get("type") == "tool_result":
                            pending.discard(str(block.get("tool_use_id", "")))
            if not pending:
                last_balanced = idx
        if pending:
            logger.warning("trim orphan tool_use blocks from thread")
            return messages[:last_balanced]
        return messages

    # 将压缩后的消息对覆盖写入 thread.jsonl，原文件备份为 thread_<ts>.jsonl.bak
    def write_compacted(self, sid: str, messages: list[dict[str, Any]]) -> None:
        path = self.session_dir(sid) / "thread.jsonl"
        ts_str = datetime.now(UTC).strftime("%Y%m%d_%H%M%S")
        bak = self.session_dir(sid) / f"thread_{ts_str}.jsonl.bak"
        if path.exists():
            path.rename(bak)
        with path.open("w", encoding="utf-8") as f:
            for msg in messages:
                row: dict[str, Any] = {"ts": _now(), "role": msg["role"], "content": msg["content"]}
                f.write(json.dumps(row, ensure_ascii=False) + "\n")

    # 读取 notes.md 全文，文件不存在时返回空字符串
    def read_notes(self, sid: str) -> str:
        path = self.session_dir(sid) / "notes.md"
        if not path.exists():
            return ""
        return path.read_text(encoding="utf-8")

    # 将一条主动笔记追加到 notes.md
    def append_note(self, sid: str, content: str, run_id: str) -> None:
        path = self.session_dir(sid)
        path.mkdir(parents=True, exist_ok=True)
        with (path / "notes.md").open("a", encoding="utf-8") as f:
            f.write(f"## Note ({_now()}, {run_id})\n{content}\n\n")


class TenantSessionStore:
    # 初始化多租户会话存储：multi_tenant=False 时直走遗留 <data>/sessions 路径保持单机兼容
    def __init__(self, data_dir: Path, *, multi_tenant: bool = True) -> None:
        self._data_dir = data_dir.expanduser()
        self._multi_tenant = multi_tenant
        self._legacy_root = self._data_dir / "sessions"
        self._users_root = self._data_dir / "users"
        self._stores: dict[str, SessionStore] = {}
        self._sid_to_user: dict[str, str] = {}
        self._legacy_sids: set[str] = set()
        self.scan_index()

    # 扫描磁盘中现有会话并重建 sid→user_id 索引
    def scan_index(self) -> None:
        self._sid_to_user.clear()
        self._legacy_sids.clear()
        if self._legacy_root.exists():
            for meta_path in self._legacy_root.glob("*/meta.json"):
                try:
                    data = json.loads(meta_path.read_text(encoding="utf-8"))
                    sess = Session.from_dict(data)
                    self._sid_to_user[sess.id] = sess.user_id
                    self._legacy_sids.add(sess.id)
                except Exception:
                    logger.warning("skip corrupt legacy meta path=%s", meta_path)
        if self._multi_tenant and self._users_root.exists():
            for meta_path in self._users_root.glob("*/sessions/*/meta.json"):
                try:
                    data = json.loads(meta_path.read_text(encoding="utf-8"))
                    sess = Session.from_dict(data)
                    self._sid_to_user[sess.id] = sess.user_id
                except Exception:
                    logger.warning("skip corrupt tenant meta path=%s", meta_path)

    # 返回指定用户专属的 SessionStore（多租户写入 users/<uid>/sessions，单机写入 sessions）
    def for_user(self, user_id: str) -> SessionStore:
        if not self._multi_tenant:
            if "__legacy__" not in self._stores:
                self._stores["__legacy__"] = SessionStore(self._legacy_root)
            return self._stores["__legacy__"]
        store = self._stores.get(user_id)
        if store is None:
            store = SessionStore(self._users_root / user_id / "sessions")
            self._stores[user_id] = store
        return store

    # 登记新创建会话的 sid→user_id 映射
    def register(self, sid: str, user_id: str) -> None:
        self._sid_to_user[sid] = user_id

    # 解析指定 sid 对应的归属 user_id（内存未命中时补扫一次磁盘）
    def resolve_owner(self, sid: str) -> str | None:
        owner = self._sid_to_user.get(sid)
        if owner is not None:
            return owner
        self.scan_index()
        return self._sid_to_user.get(sid)

    # 返回存放指定 sid 的 SessionStore（兼容多租户目录与历史遗留目录）
    def store_for_session(self, sid: str) -> SessionStore | None:
        owner = self.resolve_owner(sid)
        if owner is None:
            return None
        if sid in self._legacy_sids:
            if "__legacy__" not in self._stores:
                self._stores["__legacy__"] = SessionStore(self._legacy_root)
            return self._stores["__legacy__"]
        return self.for_user(owner)

    # 列出指定用户（或 user_id=None 时全部用户）的会话列表，按 updated_at 降序排列
    def list_sessions(self, user_id: str | None = None) -> list[Session]:
        by_id: dict[str, Session] = {}
        if self._legacy_root.exists():
            legacy_store = SessionStore(self._legacy_root)
            for s in legacy_store.list_metas():
                if user_id is None or s.user_id == user_id:
                    by_id[s.id] = s
        if self._multi_tenant and self._users_root.exists():
            if user_id is not None:
                for s in self.for_user(user_id).list_metas():
                    by_id[s.id] = s
            else:
                for user_dir in self._users_root.iterdir():
                    sessions_dir = user_dir / "sessions"
                    if sessions_dir.is_dir():
                        for s in SessionStore(sessions_dir).list_metas():
                            by_id[s.id] = s
        result = list(by_id.values())
        result.sort(key=lambda s: s.updated_at, reverse=True)
        return result

    # 在指定用户范围内定位某个 run_id 的 events.jsonl（user_id=None 仅限管理员全局排查）
    def find_run_events_file(self, run_id: str, *, user_id: str | None = None) -> Path | None:
        candidates: list[Path] = []
        if self._multi_tenant and self._users_root.exists():
            if user_id is not None:
                candidates.extend(
                    (self._users_root / user_id / "sessions").glob(f"*/runs/{run_id}/events.jsonl")
                )
            else:
                candidates.extend(
                    self._users_root.glob(f"*/sessions/*/runs/{run_id}/events.jsonl")
                )
        if self._legacy_root.exists() and (user_id is None or user_id == "local"):
            candidates.extend(self._legacy_root.glob(f"*/runs/{run_id}/events.jsonl"))
        return candidates[0] if candidates else None


# 将遗留单机目录（sessions/ 与 policy.toml）幂等迁移到 users/local/ 下，不覆盖已存在目标
def migrate_legacy_data(data_dir: Path) -> dict[str, int]:
    root = data_dir.expanduser()
    migrated = {"sessions": 0, "policy": 0}

    legacy_sessions = root / "sessions"
    target_sessions = root / "users" / "local" / "sessions"
    if legacy_sessions.is_dir():
        target_sessions.mkdir(parents=True, exist_ok=True)
        for item in legacy_sessions.iterdir():
            if item.is_dir() and (item / "meta.json").exists():
                dest = target_sessions / item.name
                if not dest.exists():
                    shutil.copytree(item, dest)
                    migrated["sessions"] += 1

    legacy_policy = root / "policy.toml"
    target_policy = root / "users" / "local" / "policy.toml"
    if legacy_policy.is_file() and not target_policy.exists():
        target_policy.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(legacy_policy, target_policy)
        migrated["policy"] = 1

    return migrated
