from __future__ import annotations

import os
import time
from collections import deque
from collections.abc import Iterator
from pathlib import Path

from .secrets import get_setting
from .utils import PROJECT_ROOT

DEFAULT_LOG_DIRS = (PROJECT_ROOT, Path("/var/log"))


def allowed_log_dirs() -> tuple[Path, ...]:
    """Directories Live Monitor may read; LIVE_LOG_DIRS replaces the defaults."""
    configured = get_setting("LIVE_LOG_DIRS")
    if not configured:
        return DEFAULT_LOG_DIRS
    return tuple(Path(item.strip()).expanduser() for item in configured.split(os.pathsep) if item.strip())


def resolve_log_path(path: str | Path) -> Path | None:
    """Return the real path if Live Monitor may read it, otherwise None.

    Symlinks are resolved first, and hidden files or folders are refused so that
    .env and .streamlit/secrets.toml stay unreadable even inside an allowed folder.
    """
    try:
        resolved = Path(path).expanduser().resolve()
        configured = get_setting("LIVE_LOG_PATH")
        if configured and resolved == Path(configured).expanduser().resolve():
            return resolved

        for directory in allowed_log_dirs():
            root = directory.resolve()
            if resolved.is_relative_to(root):
                hidden = any(part.startswith(".") for part in resolved.relative_to(root).parts)
                return None if hidden else resolved
    except (OSError, RuntimeError, ValueError):
        return None
    return None


def read_live_log(path: str | Path, max_lines: int = 1000) -> str:
    log_path = resolve_log_path(path)
    if log_path is None or not log_path.is_file():
        return ""

    try:
        with log_path.open("r", encoding="utf-8", errors="ignore") as handle:
            return "".join(deque(handle, maxlen=max_lines))
    except OSError:
        return ""


def follow_log(path: str | Path, poll_seconds: float = 2.0, start_at_end: bool = True) -> Iterator[str]:
    log_path = Path(path).expanduser()
    with log_path.open("r", encoding="utf-8", errors="ignore") as handle:
        if start_at_end:
            handle.seek(0, 2)

        while True:
            line = handle.readline()
            if line:
                yield line
                continue
            time.sleep(poll_seconds)
