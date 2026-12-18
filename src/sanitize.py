"""Neutralise attacker-controlled log content before it reaches a renderer or file format."""

from __future__ import annotations

import re

import pandas as pd
from pandas.api.types import is_datetime64_any_dtype, is_numeric_dtype

_MARKDOWN_SPECIALS = re.compile(r"([\\`*_{}\[\]()<>#|~$:!])")
_HTML_TAG_START = re.compile(r"<(?=[A-Za-z/!?])")
_BARE_URL = re.compile(r"\bhttp(?=s?://)|\bwww\.", re.IGNORECASE)
_CSV_FORMULA_PREFIXES = ("=", "+", "-", "@", "\uff1d", "\uff0b", "\uff0d", "\uff20")  # ASCII and full-width


def defang_urls(text: str) -> str:
    """Rewrite URLs as hxxp://, the usual SOC convention, so renderers do not link them."""
    return _BARE_URL.sub(lambda match: "hxxp" if match.group(0).lower() == "http" else "www[.]", text)


def prompt_safe(value: object, max_length: int = 500) -> str:
    """Flatten log text so it cannot add prompt lines or close the surrounding data tag."""
    return " ".join(str(value).split())[:max_length].replace("<", "&lt;").replace(">", "&gt;")


def escape_markdown(value: object) -> str:
    """Escape text so Markdown renders it literally (no images, links, or formatting)."""
    single_line = defang_urls(" ".join(str(value).split()))
    return _MARKDOWN_SPECIALS.sub(r"\\\1", single_line)


def defuse_markdown_links(text: str) -> str:
    """Keep Markdown formatting but disable images, links, and HTML.

    Model output can be steered by log content, and a rendered image is fetched
    automatically, which would let a log entry leak data to a remote host.
    """
    text = _HTML_TAG_START.sub("&lt;", defang_urls(text))
    return text.replace("![", "!\\[").replace("](", "]\\(").replace("]:", "]\\:")


def csv_safe(df: pd.DataFrame) -> pd.DataFrame:
    """Prefix formula-like strings with a quote so spreadsheets treat them as text.

    Use it for displayed tables too: Streamlit's built-in CSV button exports them as is.
    """

    def protect(value: object) -> object:
        if isinstance(value, str) and value.lstrip().startswith(_CSV_FORMULA_PREFIXES):
            return f"'{value}"
        return value

    safe = df.copy()
    for column in safe.columns:
        if not (is_numeric_dtype(safe[column]) or is_datetime64_any_dtype(safe[column])):
            safe[column] = safe[column].map(protect)
    return safe
