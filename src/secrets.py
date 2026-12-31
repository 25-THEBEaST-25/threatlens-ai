from __future__ import annotations

from decouple import Config, RepositoryEmpty, RepositoryEnv

from .utils import PROJECT_ROOT

ENV_FILE = PROJECT_ROOT / ".env"


def get_setting(name: str) -> str | None:
    """Read a setting from the environment, falling back to the project's .env file."""
    repository = RepositoryEnv(str(ENV_FILE)) if ENV_FILE.is_file() else RepositoryEmpty()
    return str(Config(repository)(name, default="")).strip() or None
