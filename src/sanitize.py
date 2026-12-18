"""Neutralise attacker-controlled log content before it reaches a renderer or file format."""

from __future__ import annotations

import re

import pandas as pd

_MARKDOWN_SPECIALS = re.compile(r"([\\`*_{}\[\]()<>#|~$:!])")
_HTML_TAG_START = re.compile(r"<(?=[A-Za-z/!?])")
_CSV_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")


def escape_markdown(value: object) -> str:
    """Escape text so Markdown renders it literally (no images, links, or formatting)."""
    single_line = " ".join(str(value).split())
    return _MARKDOWN_SPECIALS.sub(r"\\\1", single_line)


def defuse_markdown_links(text: str) -> str:
    """Keep Markdown formatting but disable images, links, and HTML.

    Model output can be steered by log content, and a rendered image is fetched
    automatically, which would let a log entry leak data to a remote host.
    """
    text = _HTML_TAG_START.sub("&lt;", text)
    return text.replace("![", "!\\[").replace("](", "]\\(").replace("]:", "]\\:")


def csv_safe(df: pd.DataFrame) -> pd.DataFrame:
    """Prefix formula-like strings with a quote so spreadsheets treat them as text."""

    def protect(value: object) -> object:
        if isinstance(value, str) and value.startswith(_CSV_FORMULA_PREFIXES):
            return f"'{value}"
        return value

    return df.map(protect)
