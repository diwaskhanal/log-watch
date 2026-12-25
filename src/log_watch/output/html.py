"""One self-contained HTML page: no scripts, no outside files.

All log text goes through ``html.escape``. As a second safety net the page has a
content security policy that forbids scripts and any loading, so even a mistake
here could not run code from a log line.
"""

from __future__ import annotations

import base64
import hashlib
from html import escape

from log_watch import __version__
from log_watch.findings import Finding, facts, when
from log_watch.output.report import Report

_MAX_TIMELINE = 40

_CSS = """
:root{color-scheme:light dark;--page:#f6f6f4;--card:#fff;--ink:#1c1c1a;--soft:#5f5e5a;
--line:#dddcd6;--track:#ecebe6;--code:#f3f2ee;--critical:#dc3c3d;--high:#f18a59;--medium:#fbb315;
--low:#8d8c86}
@media(prefers-color-scheme:dark){:root{--page:#111;--card:#191919;--ink:#f0efec;--soft:#a9a8a2;
--line:#33322f;--track:#2a2926;--code:#222120}}
*{box-sizing:border-box}
body{margin:0;background:var(--page);color:var(--ink);font:16px/1.5 system-ui,sans-serif}
main{max-width:960px;margin:0 auto;padding:32px 16px 48px}
h1{font-size:1.6rem;margin:0}h2{font-size:1.15rem;margin:32px 0 12px}
p{margin:4px 0}.soft{color:var(--soft)}
.card{background:var(--card);border:1px solid var(--line);border-radius:8px;padding:16px;
margin:0 0 12px}
.tiles{display:grid;grid-template-columns:repeat(4,1fr);gap:12px;margin:24px 0 0}
.tiles .card{margin:0}.tiles b{display:block;font-size:1.9rem;line-height:1.2}
.dot{display:inline-block;width:10px;height:10px;border-radius:50%;margin-right:6px}
.dot.critical{background:var(--critical)}.dot.high{background:var(--high)}
.dot.medium{background:var(--medium)}.dot.low{background:var(--low)}
rect.critical{fill:var(--critical)}rect.high{fill:var(--high)}
rect.medium{fill:var(--medium)}rect.low{fill:var(--low)}rect.track{fill:var(--track)}
.row{display:grid;grid-template-columns:minmax(0,2fr) minmax(0,3fr);gap:4px 16px;
align-items:center;padding:5px 0;font-size:.9rem}
.row svg{display:block;width:100%;height:10px}
.axis{display:flex;justify-content:space-between;font-size:.8rem}
.ends{grid-column:2}
.head{display:flex;flex-wrap:wrap;gap:4px 12px;align-items:baseline}
.head h3{font-size:1.05rem;margin:0}.level{font-weight:600;font-size:.85rem;white-space:nowrap}
.key,code,pre{font-family:ui-monospace,Menlo,Consolas,monospace;overflow-wrap:anywhere}
dl{display:grid;grid-template-columns:7rem minmax(0,1fr);gap:4px 12px;margin:12px 0}
dt{color:var(--soft)}dd{margin:0;overflow-wrap:anywhere}
summary{cursor:pointer}
pre{background:var(--code);border-radius:6px;padding:10px;margin:8px 0 0;font-size:.8rem;
white-space:pre-wrap}
.scroll{overflow-x:auto}table{border-collapse:collapse;width:100%;font-size:.9rem}
th,td{text-align:left;padding:6px 12px 6px 0;border-bottom:1px solid var(--line)}
td.n,th.n{text-align:right;font-variant-numeric:tabular-nums}
@media(max-width:600px){.tiles{grid-template-columns:repeat(2,1fr)}.row{grid-template-columns:
minmax(0,1fr)}.ends{grid-column:1}dl{grid-template-columns:minmax(0,1fr);gap:0}dd{margin:0 0 8px}}
@media print{body{background:#fff}.card{break-inside:avoid}}
"""


def _level(severity: str) -> str:
    name = escape(severity)
    return f'<span class="level"><span class="dot {name}"></span>{name.capitalize()}</span>'


def _timeline(report: Report) -> str:
    period = report.period()
    if not report.findings or not period:
        return ""
    start, end = period
    length = max(end - start, 1.0)
    rows = []
    shown = sorted(report.findings[:_MAX_TIMELINE], key=lambda item: item.seen.first_seen)
    for item in shown:
        left = min(max((item.seen.first_seen - start) / length, 0), 1) * 990
        width = max(
            min((item.seen.last_seen - item.seen.first_seen) / length * 1000, 1000 - left), 10
        )
        label = f"{item.title}: {when(item.seen.first_seen)} to {when(item.seen.last_seen)}"
        rows.append(
            f'<div class="row"><div>{_level(item.severity)} {escape(item.title)} '
            f'<span class="key soft">{escape(item.key)}</span></div>'
            f'<svg viewBox="0 0 1000 10" preserveAspectRatio="none" role="img" '
            f'aria-label="{escape(label)}"><title>{escape(label)}</title>'
            f'<rect class="track" y="4" width="1000" height="2"/>'
            f'<rect class="{escape(item.severity)}" x="{left:.1f}" width="{width:.1f}" '
            'height="10"/>'
            "</svg></div>"
        )
    more = len(report.findings) - len(shown)
    note = (
        f'<p class="soft">{more} less serious findings are not in this picture.</p>' if more else ""
    )
    return (
        '<section><h2>When it happened</h2><div class="card">'
        + "".join(rows)
        + f'<div class="row"><div class="axis soft ends"><span>{when(start)}</span>'
        f"<span>{when(end)}</span></div></div>{note}</div></section>"
    )


def _finding(item: Finding) -> str:
    details = "".join(
        f"<dt>{escape(name)}</dt><dd>{escape(text)}</dd>" for name, text in facts(item)
    )
    lines = "\n".join(f"{line.file}:{line.line}  {line.text}" for line in item.seen.evidence)
    return (
        f'<article class="card"><div class="head">{_level(item.severity)}'
        f'<h3>{escape(item.title)}</h3><span class="key">{escape(item.key)}</span></div>'
        f"<p>{escape(item.explain)}</p><dl>{details}</dl>"
        f"<p><b>What to check:</b> {escape(item.check)}</p>"
        f"<details><summary>Log lines ({len(item.seen.evidence)})</summary>"
        f"<pre>{escape(lines)}</pre></details></article>"
    )


def _inputs(report: Report) -> str:
    rows = "".join(
        f"<tr><td>{escape(item.file)}{'<br>Warning: ' + escape(item.error) if item.error else ''}"
        f'</td><td>{escape(item.format)}</td><td class="n">{item.lines:,}</td>'
        f'<td class="n">{item.events:,}</td><td class="n">{item.broken:,}</td></tr>'
        for item in report.inputs
    )
    return (
        '<section><h2>Files read</h2><div class="card scroll"><table><tr><th>File</th><th>Type</th>'
        '<th class="n">Lines</th><th class="n">Used</th><th class="n">Not understood</th></tr>'
        f"{rows}</table></div></section>"
    )


def render(report: Report) -> str:
    tiles = "".join(
        f'<div class="card">{_level(name)}<b>{number}</b></div>'
        for name, number in report.totals().items()
    )
    findings = "".join(_finding(item) for item in report.findings) or (
        '<p class="card">Nothing suspicious was found. This only covers the rules that ran.</p>'
    )
    if report.not_kept:
        findings += f'<p class="card">{report.not_kept:,} more findings are not shown.</p>'
    style_hash = base64.b64encode(hashlib.sha256(_CSS.encode()).digest()).decode()
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" \
content="default-src 'none'; style-src 'sha256-{style_hash}'; base-uri 'none'; form-action 'none'">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="referrer" content="no-referrer">
<title>log-watch report</title>
<style>{_CSS}</style>
</head>
<body>
<main>
<h1>Log report</h1>
<p class="soft">Made by log-watch {escape(__version__)} on {when(report.made_at)}</p>
<div class="tiles">{tiles}</div>
{_timeline(report)}
<section><h2>Findings</h2>{findings}</section>
{_inputs(report)}
</main>
</body>
</html>
"""
