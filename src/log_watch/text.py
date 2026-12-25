"""Make untrusted log text safe to show.

Anyone who can reach a server can choose part of what ends up in its logs (a
user name, a web address, a browser name). So log text is never trusted here.
"""

from __future__ import annotations

import re

_SCHEME = re.compile(r"\b(h)tt(ps?)://", re.IGNORECASE)


def clean(text: str, limit: int = 300) -> str:
    """Return one printable line: control, colour and hidden characters become visible codes.

    This stops log text from moving the cursor, changing colours, adding fake
    lines, or using right-to-left tricks to look like something else.
    """
    cut = len(text) > limit
    if cut:
        text = text[:limit]
    if not text.isprintable():
        text = "".join(char if char.isprintable() else _escape(char) for char in text)
    return text + "..." if cut else text


def _escape(char: str) -> str:
    if char == "\t":
        return " "
    code = ord(char)
    if code <= 0xFF:
        return f"\\x{code:02x}"
    return f"\\u{code:04x}" if code <= 0xFFFF else f"\\U{code:08x}"


def for_message(text: str, limit: int = 200) -> str:
    """Clean text for chat and email: also no working links, mentions or code fences."""
    text = clean(text, limit)
    text = _SCHEME.sub(r"\1xx\2://", text)
    # A zero-width space would be hidden from the reader, so use visible swaps.
    return text.replace("`", "'").replace("@", "(at)")
