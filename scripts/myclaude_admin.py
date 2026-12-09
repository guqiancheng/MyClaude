#!/usr/bin/env python3
"""部门运维管理工具：签发成员访问令牌哈希、统计按人 Token 用量账单。"""
from __future__ import annotations

import argparse
import json
from collections import defaultdict
from pathlib import Path

from my_claude.core.auth import generate_token, hash_token
from my_claude.core.session.store import migrate_legacy_data


# 为指定员工生成一次性展示的随机令牌以及可写入 deploy/users.toml 的哈希配置块
def _cmd_issue_token(user_id: str, role: str) -> None:
    token = generate_token()
    thash = hash_token(token)
    print("# 将以下原始令牌通过私密渠道发给该员工（仅展示一次，勿写入仓库）：")
    print(f"TOKEN={token}\n")
    print("# 将以下配置块追加到 deploy/users.toml：")
    print("[[users]]")
    print(f'id = "{user_id}"')
    print(f'role = "{role}"')
    print(f'token_hash = "{thash}"')
    print("revoked = false")


# 读取 audit/usage.jsonl（含 .1 备份）并按 (user_id, model) 汇总 Token 消耗
def _cmd_usage_report(audit_dir: Path) -> None:
    files = [audit_dir / "usage.jsonl.1", audit_dir / "usage.jsonl"]
    totals: dict[tuple[str, str], dict[str, int]] = defaultdict(
        lambda: {"calls": 0, "input": 0, "output": 0, "cache_read": 0}
    )
    for fpath in files:
        if not fpath.exists():
            continue
        for line in fpath.read_text(encoding="utf-8").splitlines():
            if not line.strip():
                continue
            try:
                row = json.loads(line)
            except json.JSONDecodeError:
                continue
            key = (str(row.get("user_id", "unknown")), str(row.get("model", "unknown")))
            bucket = totals[key]
            bucket["calls"] += 1
            bucket["input"] += int(row.get("input_tokens", 0))
            bucket["output"] += int(row.get("output_tokens", 0))
            bucket["cache_read"] += int(row.get("cache_read_input_tokens", 0))

    if not totals:
        print(f"No usage records found under {audit_dir}")
        return

    print(f"{'USER':<16} {'MODEL':<26} {'CALLS':>7} {'INPUT':>10} {'OUTPUT':>10} {'CACHE_READ':>12}")
    print("-" * 86)
    for (uid, model), stats in sorted(totals.items()):
        print(
            f"{uid:<16} {model:<26} {stats['calls']:>7} "
            f"{stats['input']:>10} {stats['output']:>10} {stats['cache_read']:>12}"
        )


# 解析子命令并分发执行
def main() -> None:
    parser = argparse.ArgumentParser(description="MyClaude 运维管理工具")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_tok = sub.add_parser("issue-token", help="为部门成员生成高熵令牌与 users.toml 哈希片段")
    p_tok.add_argument("--user", required=True, help="员工唯一 ID（仅限字母数字下划线横线）")
    p_tok.add_argument("--role", choices=("user", "admin"), default="user")

    p_rep = sub.add_parser("usage-report", help="按用户与模型汇总 Token 消耗账单")
    p_rep.add_argument("--audit-dir", default="/data/myclaude/audit", help="审计日志目录")

    p_mig = sub.add_parser("migrate-legacy", help="将单机遗留 sessions/ 与 policy.toml 幂等迁移到 users/local/")
    p_mig.add_argument("--data-dir", default="/data/myclaude", help="数据根目录")

    args = parser.parse_args()
    if args.cmd == "issue-token":
        _cmd_issue_token(args.user, args.role)
    elif args.cmd == "usage-report":
        _cmd_usage_report(Path(args.audit_dir).expanduser())
    elif args.cmd == "migrate-legacy":
        res = migrate_legacy_data(Path(args.data_dir))
        print(f"Migrated sessions={res['sessions']} policy={res['policy']}")


if __name__ == "__main__":
    main()
