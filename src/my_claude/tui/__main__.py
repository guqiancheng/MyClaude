from __future__ import annotations

import argparse
import logging
import logging.handlers
import os
import sys
from pathlib import Path

from my_claude.cli.commands.core import ensure_local_core_running
from my_claude.core.config import get_config, get_data_dir
from my_claude.tui.app import MyClaudeTuiApp


# TUI 文件日志初始化：不写 stderr（避免干扰 Textual 渲染），只写滚动文件
def _setup_logging(level: str) -> None:
    raw = os.environ.get("MYCLAUDE_TUI_LOG_FILE")
    log_path = Path(raw).expanduser() if raw else get_data_dir() / "logs" / "tui.log"
    log_path.parent.mkdir(parents=True, exist_ok=True)
    handler = logging.handlers.RotatingFileHandler(
        log_path, maxBytes=5 * 1024 * 1024, backupCount=3, encoding="utf-8"
    )
    handler.setFormatter(
        logging.Formatter(
            'level=%(levelname)s ts=%(asctime)s source=%(name)s msg="%(message)s"',
            datefmt="%Y-%m-%dT%H:%M:%S",
        )
    )
    root = logging.getLogger()
    root.setLevel(getattr(logging, level.upper(), logging.DEBUG))
    root.handlers.clear()
    root.addHandler(handler)


# myclaude-tui 入口：解析参数、按需自动拉起本地 core 并启动 TUI 应用
def main() -> None:
    parser = argparse.ArgumentParser(prog="myclaude-tui", description="MyClaude TUI")
    parser.add_argument(
        "--replay",
        metavar="RUN_ID",
        help="Replay events from a past run on connect",
    )
    parser.add_argument(
        "--no-autostart",
        action="store_true",
        help="Do not automatically start local core if it is not running",
    )
    args = parser.parse_args()

    config = get_config()
    _setup_logging(config.logging.level)
    if not args.no_autostart:
        ok, err = ensure_local_core_running(config)
        if not ok:
            print(f"error: {err}", file=sys.stderr)
            sys.exit(1)
    token = os.environ.get("MYCLAUDE_TOKEN") or None
    app = MyClaudeTuiApp(
        config.host,
        config.port,
        replay_run_id=args.replay,
        auth_token=token,
        cwd=str(Path.cwd().resolve()),
    )
    app.run()


if __name__ == "__main__":
    main()
