"""The one shape that every log line is turned into."""

from __future__ import annotations

import enum
import ipaddress
from dataclasses import dataclass
from functools import lru_cache

LOGIN_FAILED = "login_failed"
LOGIN_OK = "login_ok"
UNKNOWN_USER = "unknown_user"
WEB_REQUEST = "web_request"
APP_ERROR = "app_error"
REQUEST_BLOCKED = "request_blocked"
SQL_ERROR = "sql_error"

KINDS = (
    LOGIN_FAILED,
    LOGIN_OK,
    UNKNOWN_USER,
    WEB_REQUEST,
    APP_ERROR,
    REQUEST_BLOCKED,
    SQL_ERROR,
)
SOURCES = ("auth", "web", "odoo", "nginx-error", "postgres")


class Skip(enum.Enum):
    """Why a line gave no event."""

    IGNORED = "ignored"  # a normal line that no rule needs
    BROKEN = "broken"  # not in the expected format


@dataclass(slots=True)
class Event:
    ts: float  # seconds since 1970, UTC
    kind: str
    source: str
    ip: str | None = None
    user: str | None = None
    method: str = ""
    path: str = ""
    status: int = 0
    agent: str = ""
    referer: str = ""
    count: int = 1  # syslog can fold repeats into one line
    raw: str = ""
    file: str = ""
    line_no: int = 0


@lru_cache(maxsize=65536)
def clean_ip(text: str) -> str | None:
    """Return a normal form of an IP address, or None if it is not one."""
    try:
        address = ipaddress.ip_address(text)
    except ValueError:
        return None
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped:
        address = address.ipv4_mapped
    return str(address)
