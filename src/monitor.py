from __future__ import annotations

import os
import time
from collections import deque
from collections.abc import Iterator
from pathlib import Path

from .secrets import get_setting
from .utils import PROJECT_ROOT

DEFAULT_LOG_DIRS = (PROJECT_ROOT, Path("/var/log"))
# The project folder also holds code and possibly credentials, so only logs are readable there.
PROJECT_LOG_SUFFIXES = (".log", ".txt")
MAX_TAIL_BYTES = 10 * 1024 * 1024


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
                wrong_type = root == PROJECT_ROOT and resolved.suffix.lower() not in PROJECT_LOG_SUFFIXES
                return None if hidden or wrong_type else resolved
    except (OSError, RuntimeError, ValueError):
        return None
    return None


def read_live_log(path: str | Path, max_lines: int = 1000) -> str:
    log_path = resolve_log_path(path)
    if log_path is None:
        return ""

    try:
        if not log_path.is_file():
            return ""
        with open(log_path, "rb", opener=_open_without_following) as handle:
            size = handle.seek(0, os.SEEK_END)
            start = max(0, size - MAX_TAIL_BYTES)
            handle.seek(start)
            data = handle.read(MAX_TAIL_BYTES)
    except OSError:
        return ""

    if start:  # drop the line cut in half by the byte limit
        data = data.partition(b"\n")[2]
    return b"".join(deque(data.splitlines(keepends=True), maxlen=max_lines)).decode("utf-8", errors="ignore")


def _open_without_following(path: str, flags: int) -> int:
    # The path is already resolved, so a symlink here was swapped in after the check.
    return os.open(path, flags | getattr(os, "O_NOFOLLOW", 0))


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
