"""A small web page about the past findings, for this computer only.

The page shows log text, so it is kept private in four ways: the server listens
only on 127.0.0.1; the address holds a secret that changes at every start, so
other users of the same computer cannot open it; requests with another host name
are refused, which stops websites from reading it through the browser; and the
page has no scripts and a policy that forbids them.
"""

from __future__ import annotations

import base64
import hashlib
import secrets
import time
from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass
from html import escape
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlencode, urlsplit

from log_watch.baseline import DAY
from log_watch.events import SOURCES
from log_watch.findings import Finding, by_severity, when
from log_watch.history import History, HistoryError
from log_watch.output.html import CSS, finding_card, level
from log_watch.rules import SEVERITIES

HOUR = 3600.0
PERIODS = {  # name -> (label, length, width of one bar)
    "24h": ("Last 24 hours", DAY, HOUR),
    "7d": ("Last 7 days", 7 * DAY, DAY),
    "30d": ("Last 30 days", 30 * DAY, DAY),
    "90d": ("Last 90 days", 90 * DAY, 3 * DAY),
    "1y": ("Last year", 364 * DAY, 7 * DAY),
}
MAX_CARDS = 100
_LEVELS = tuple(reversed(SEVERITIES))

_CSS = (
    CSS
    + """
:root{--bar:#257de0}@media(prefers-color-scheme:dark){:root{--bar:#338ced}}
rect.bar{fill:var(--bar)}
form{display:flex;flex-wrap:wrap;gap:12px;align-items:end;margin:20px 0 0}
label{display:grid;gap:4px;font-size:.85rem;color:var(--soft)}
select,button{font:inherit;color:var(--ink);background:var(--card);border:1px solid var(--line);
border-radius:6px;padding:8px 10px;min-height:42px}
button{cursor:pointer;font-weight:600}
a{color:inherit}a:hover{text-decoration-thickness:2px}
:focus-visible{outline:2px solid var(--bar);outline-offset:2px}
.lane{display:grid;grid-template-columns:7rem minmax(0,1fr);gap:0 16px;align-items:end;
padding:8px 0 0}
.lane svg{display:block;width:100%;height:44px;border-bottom:1px solid var(--line)}
.lane .count{display:block;font-size:.85rem;color:var(--soft)}
.lane g:hover rect:last-child{opacity:.75}
.hit{fill:transparent}
.two{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:12px}
.two .card{margin:0}.two h2{margin-top:0}
.two td svg{display:block;width:100%;height:10px}.two td.wide{width:35%}
td .key{font-size:.85rem}
@media(max-width:600px){.two{grid-template-columns:minmax(0,1fr)}.lane{grid-template-columns:
minmax(0,1fr)}}
"""
)
_STYLE_HASH = base64.b64encode(hashlib.sha256(_CSS.encode()).digest()).decode()
_HEADERS = {
    "Content-Type": "text/html; charset=utf-8",
    "Content-Security-Policy": f"default-src 'none'; style-src 'sha256-{_STYLE_HASH}'; "
    "base-uri 'none'; form-action 'self'; frame-ancestors 'none'",
    "Referrer-Policy": "no-referrer",
    "X-Content-Type-Options": "nosniff",
    "Cache-Control": "no-store",
}


@dataclass(frozen=True)
class Filters:
    period: str = "30d"
    severity: str = ""
    source: str = ""
    ip: str = ""

    @classmethod
    def from_query(cls, query: str) -> Filters:
        """Unknown values are ignored, so an odd address shows the normal page."""
        given = {name: values[0] for name, values in parse_qs(query, max_num_fields=20).items()}

        def one_of(name: str, allowed: tuple[str, ...], default: str) -> str:
            return given.get(name, "") if given.get(name) in allowed else default

        return cls(
            one_of("period", tuple(PERIODS), "30d"),
            one_of("severity", SEVERITIES, ""),
            one_of("source", SOURCES, ""),
            given.get("ip", "")[:50],
        )

    def link(self, **changes: str) -> str:
        return "?" + urlencode({name: v for name, v in (vars(self) | changes).items() if v})

    def match(self, item: Finding) -> bool:
        return (
            (not self.severity or item.severity == self.severity)
            and (not self.source or item.source == self.source)
            and (not self.ip or self.ip in _addresses(item))
        )


def _addresses(item: Finding) -> list[str]:
    return [item.key] if item.key_type == "ip" else item.seen.ips


def _select(name: str, label: str, options: list[tuple[str, str]], chosen: str) -> str:
    items = "".join(
        f'<option value="{escape(value)}"{" selected" if value == chosen else ""}>'
        f"{escape(text)}</option>"
        for value, text in options
    )
    return f'<label>{label}<select name="{name}">{items}</select></label>'


def _form(filters: Filters) -> str:
    severities = [("", "All"), *((name, name.capitalize()) for name in _LEVELS)]
    fields = (
        _select("period", "Time", [(k, v[0]) for k, v in PERIODS.items()], filters.period)
        + _select("severity", "Severity", severities, filters.severity)
        + _select("source", "Log", [("", "All"), *((n, n) for n in SOURCES)], filters.source)
    )
    if filters.ip:
        fields += f'<input type="hidden" name="ip" value="{escape(filters.ip)}">'
    note = ""
    if filters.ip:
        note = (
            f'<p>Only alerts about <span class="key">{escape(filters.ip)}</span>. '
            f'<a href="{escape(filters.link(ip=""))}">Show all addresses</a></p>'
        )
    return f'<form method="get">{fields}<button>Show</button></form>{note}'


def _chart(findings: list[Finding], filters: Filters, now: float) -> str:
    _, length, width = PERIODS[filters.period]
    number = round(length / width)
    # Bars start at whole hours or days, and the last one holds the present moment.
    unit = HOUR if width == HOUR else DAY
    first = (now // unit + 1) * unit - number * width
    counts: dict[str, Counter[int]] = {name: Counter() for name in _LEVELS}
    for item in findings:
        slot = int((item.seen.last_seen - first) // width)
        counts[item.severity][min(max(slot, 0), number - 1)] += 1
    top = max((max(lane.values()) for lane in counts.values() if lane), default=1)
    names = [when(first + slot * width)[: 16 if width == HOUR else 10] for slot in range(number)]
    space = 1000 / number
    thick = min(space * 0.75, 30)
    lanes = []
    for name in _LEVELS:
        bars = []
        for slot, count in sorted(counts[name].items()):
            text = escape(f"{names[slot]}: {count} {name}")
            height = max(40 * count / top, 3)
            left = slot * space + (space - thick) / 2
            bars.append(
                f'<g><title>{text}</title><rect class="hit" x="{slot * space:.1f}" '
                f'width="{space:.1f}" height="44"/><rect class="{name}" x="{left:.1f}" '
                f'y="{44 - height:.1f}" width="{thick:.1f}" height="{height:.1f}"/></g>'
            )
        total = counts[name].total()
        lanes.append(
            f'<div class="lane"><div>{level(name)}<span class="count">{total:,} in total</span>'
            f'</div><svg viewBox="0 0 1000 44" preserveAspectRatio="none" role="img" '
            f'aria-label="{total} {name} alerts">{"".join(bars)}</svg></div>'
        )
    used = sorted({slot for lane in counts.values() for slot in lane}, reverse=True)
    rows = "".join(
        f"<tr><td>{names[slot]}</td>"
        + "".join(f'<td class="n">{counts[name][slot]:,}</td>' for name in _LEVELS)
        + "</tr>"
        for slot in used
    )
    heads = "".join(f'<th class="n">{name.capitalize()}</th>' for name in _LEVELS)
    return (
        '<section><h2>Alerts over time</h2><div class="card">'
        f'<p class="soft">The tallest bar is {top:,}. Each alert is shown at the time it was last '
        "active. Times are in UTC.</p>"
        + "".join(lanes)
        + f'<div class="lane"><div></div><div class="axis soft"><span>{names[0]}</span>'
        f"<span>{names[-1]}</span></div></div>"
        f'<details><summary>Show as a table</summary><div class="scroll"><table>'
        f"<tr><th>Time</th>{heads}</tr>{rows}</table></div></details></div></section>"
    )


def _ranking(title: str, head: str, rows: list[tuple[str, int]]) -> str:
    top = max((count for _, count in rows), default=1)
    body = "".join(
        f'<tr><td>{label}</td><td class="wide"><svg viewBox="0 0 100 10" '
        f'preserveAspectRatio="none" aria-hidden="true"><rect class="bar" '
        f'width="{100 * count / top:.1f}" height="10"/></svg></td><td class="n">{count:,}</td></tr>'
        for label, count in rows
    )
    return (
        f'<div class="card"><h2>{title}</h2><table><tr><th>{head}</th><th></th>'
        f'<th class="n">Alerts</th></tr>{body}</table></div>'
    )


def _rankings(findings: list[Finding], filters: Filters) -> str:
    ips = Counter(ip for item in findings for ip in _addresses(item))
    kinds = Counter(item.title for item in findings)
    addresses = [
        (f'<a class="key" href="{escape(filters.link(ip=ip))}">{escape(ip)}</a>', count)
        for ip, count in ips.most_common(8)
    ]
    titles = [(escape(title), count) for title, count in kinds.most_common(8)]
    first = _ranking("Top addresses", "Address", addresses) if addresses else ""
    return f'<section class="two">{first}{_ranking("What happened", "Kind", titles)}</section>'


def render(findings: list[Finding], filters: Filters, now: float) -> str:
    chosen = [item for item in findings if filters.match(item)]
    totals = Counter(item.severity for item in chosen)
    tiles = "".join(f'<div class="card">{level(n)}<b>{totals[n]:,}</b></div>' for n in _LEVELS)
    if chosen:
        cards = "".join(finding_card(item) for item in by_severity(chosen)[:MAX_CARDS])
        if len(chosen) > MAX_CARDS:
            cards += (
                f'<p class="card">{len(chosen) - MAX_CARDS:,} more alerts are not listed. '
                "Choose a shorter time or one severity to see them.</p>"
            )
        parts = _chart(chosen, filters, now) + _rankings(chosen, filters)
        parts += f"<section><h2>Alerts, worst first</h2>{cards}</section>"
    else:
        parts = (
            '<p class="card">No alerts for this choice. Try a longer time, or fill the history '
            "with <code>log-watch scan LOG --history FILE</code>.</p>"
        )
    return _page(
        f'<h1>Security alerts</h1><p class="soft">Loaded {when(now)}. Press Show or reload the '
        f'page for the newest.</p>{_form(filters)}<div class="tiles">{tiles}</div>{parts}'
    )


def _page(body: str) -> str:
    return (
        '<!DOCTYPE html>\n<html lang="en"><head><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width, initial-scale=1">'
        f"<title>log-watch dashboard</title><style>{_CSS}</style></head>"
        f"<body><main>{body}</main></body></html>\n"
    )


def make_server(
    path: str, port: int, clock: Callable[[], float] = time.time
) -> tuple[ThreadingHTTPServer, str]:
    """Return the server and the full address of its page."""
    History(path, create=False).close()  # a wrong file is noticed now, not at the first visit
    secret = secrets.token_urlsafe(16)

    class Handler(BaseHTTPRequestHandler):
        server_version, sys_version = "log-watch", ""
        timeout = 10

        def do_GET(self) -> None:
            target = urlsplit(self.path)
            host = self.headers.get("Host", "").rpartition(":")[0]
            if host not in ("127.0.0.1", "localhost") or not secrets.compare_digest(
                target.path.encode(), f"/{secret}/".encode()
            ):
                self._answer(404, _page("<h1>Not found</h1><p>Use the address that log-watch "
                                        "printed when it started.</p>"))  # fmt: skip
                return
            now = clock()
            try:
                filters = Filters.from_query(target.query)
            except ValueError:
                filters = Filters()
            try:
                history = History(path, create=False)
                try:
                    findings = history.findings(now - PERIODS[filters.period][1])
                finally:
                    history.close()
            except HistoryError as error:
                self._answer(500, _page(f"<h1>Cannot show alerts</h1><p>{escape(str(error))}</p>"))
                return
            self._answer(200, render(findings, filters, now))

        def _answer(self, status: int, text: str) -> None:
            body = text.encode("utf-8", errors="replace")
            self.send_response(status)
            for name, value in _HEADERS.items():
                self.send_header(name, value)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format: str, *args: object) -> None:
            pass  # the secret address must not end up in a log

    server = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    server.daemon_threads = True
    return server, f"http://127.0.0.1:{server.server_address[1]}/{secret}/"
