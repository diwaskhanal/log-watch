# log-watch

log-watch reads server logs, spots suspicious activity and sends alerts. It understands SSH logins, web server logs (nginx, Apache, Caddy), PostgreSQL logs and Odoo server logs. It can learn what is normal for each account, and has a small dashboard.

It only watches and reports. It never blocks an address and never contacts the machines it sees in the logs.

![A password attack is caught while it happens](docs/demo.gif)

*`log-watch demo`: a made-up password attack is caught while it happens.*

![The dashboard with three weeks of alerts](docs/dashboard.jpg)

*The dashboard, with three weeks of made-up alerts.*

## Try it in one minute

With Docker:

```bash
git clone https://github.com/diwaskhanal/log-watch.git
cd log-watch
docker build -t log-watch .
docker run --rm -t log-watch demo
```

The demo plays a made-up attack through the real rules. It needs no server, no log files and no network.

## Quick start

With Docker, after the build above:

```bash
docker run --rm -v "$PWD/examples/logs:/logs:ro" log-watch scan auth.log access.log odoo.log nginx-error.log postgres.log
```

Or with Python 3.11 or newer. There are no other packages to install.

```bash
python3 -m venv .venv
.venv/bin/pip install .
.venv/bin/log-watch demo
.venv/bin/log-watch scan examples/logs/*.log --html report.html
```

![A report made from the sample logs](docs/report.jpg)

*A report made from the sample logs. All data is made up.*

## Commands

| Command | What it does |
|---|---|
| `log-watch scan LOG...` | Reads finished files, also `.gz` |
| `log-watch follow LOG...` | Watches live files until you stop it, and keeps going when logs are rotated |
| `log-watch report result.json -o report.html` | Turns a saved result into a web page |
| `log-watch dashboard history.db` | Shows past alerts in the browser |
| `log-watch demo` | Plays a made-up attack and catches it |
| `log-watch rules` | Lists the rules. `log-watch rules brute-force` explains one |

Useful options for `scan` and `follow`:

- `--json FILE` and `--html FILE` save the result. Only your user can read a new file, because it holds log text.
- `--history FILE` remembers alerts and normal logins (see [Memory and dashboard](#memory-and-dashboard)).
- `--output json` prints JSON instead of text.
- `-c FILE` uses a settings file. See [examples/config.toml](examples/config.toml).
- `--send-alerts` sends alerts (see below).
- `--fail-on high` (only `scan`) ends with exit code 1 if there is a finding this serious.

The log type is found by itself. To set it, write the type before the file, for example `web=FILE`:

| Type | Log |
|---|---|
| `auth` | SSH logins from `auth.log`, `secure` or `journalctl` |
| `web` | nginx and Apache access logs |
| `caddy` | Caddy access logs (JSON) |
| `nginx-error` | nginx error log: failed basic auth logins, blocked requests, faults |
| `postgres` | PostgreSQL log: logins, refused connections, errors |
| `odoo` | Odoo server log |

PostgreSQL does not write the address of a failed login. Set `log_connections = on` to see it.

For the systemd journal, use a pipe:

```bash
journalctl -u ssh -f -o short-iso | log-watch follow -
```

## The rules

| Rule | Severity | What it looks for | MITRE ATT&CK |
|---|---|---|---|
| `brute-force` | medium | 10 failed logins from one address in 5 minutes | T1110.001 |
| `slow-guessing` | medium | 20 failed logins from one address in 6 hours | T1110.001 |
| `unusual-address` | medium | A login from a network the account never used | T1078 |
| `unusual-hour` | low | A login at a time of day when the account never logged in | T1078 |
| `password-spraying` | high | One address fails on 6 different accounts in 15 minutes | T1110.003 |
| `account-under-attack` | high | One account fails from 6 different addresses in 15 minutes | T1110.001 |
| `success-after-failures` | critical | 5 failed logins, then one that works, in 10 minutes | T1078 |
| `unknown-users` | low | 5 SSH logins for users that do not exist, in 10 minutes | T1110 |
| `path-scanning` | medium | 20 different missing or forbidden pages in 2 minutes | T1595.003 |
| `sensitive-files` | low | A request for a file such as `.env` or `.git/config` | T1595.003 |
| `injection-probe` | high | SQL, script, command or Log4Shell attack text | T1190 |
| `path-traversal` | high | `../` or a system file name in a web address | T1190 |
| `web-error-spike` | medium | 20 web errors (5xx) in 5 minutes, and 5 times the usual rate | none |
| `app-error-spike` | medium | The same for errors in the Odoo log | none |
| `server-error-spike` | medium | The same for errors in the nginx error log or PostgreSQL | none |
| `blocked-requests` | medium | nginx blocked 20 requests from one address in 5 minutes | T1595 |
| `database-login-failures` | high | 10 failed database logins for one account in 5 minutes | T1110.001 |
| `database-probing` | high | 5 times broken SQL in the database log in 10 minutes | T1190 |

The error rules have no ATT&CK technique because a rise in errors is usually an ordinary fault.

Repeats are grouped. One attack is one finding, however many log lines it has. During a long attack, `follow` gives a reminder every 15 minutes at most.

### Change a rule

Put the new values in a settings file:

```toml
[allow]
ips = ["192.0.2.6"] # never report this address

[rules.brute-force]
threshold = 20
window = "10m"
```

### Add a rule

Rules are plain text in [default.toml](src/log_watch/rules/default.toml). To add one, write a file like this and use it with `--rules my-rules.toml`:

```toml
[[rule]]
id = "slow-path-scanning"
title = "Slow search for hidden web pages"
severity = "low"
type = "distinct"
event = "web_request"
status = [403, 404]
group_by = "ip"
distinct = "path"
threshold = 40
window = "1h"
unless = "path-scanning" # stay quiet while this rule reports the same address
explain = "Going slowly is a way to stay below normal limits."
```

`log-watch rules --rules my-rules.toml` checks the file and explains any mistake. A rule with the same `id` replaces the built-in one. The six rule types are explained at the top of `default.toml`.

## Memory and dashboard

With `--history`, log-watch keeps its alerts and what is normal for each account in one file:

```bash
log-watch follow /var/log/auth.log --history history.db
log-watch dashboard history.db
```

**Unusual logins.** The two `unusual` rules compare each login with the earlier ones of the same account. They stay quiet until an account has 20 logins on 7 different days. "Around the same time" means up to two hours before or after a usual hour. A network is the first three numbers of an address, because homes and phones change address. Accounts that use many networks get no network alerts.

**Dashboard.** It shows alerts over time, the top addresses and the full list, with filters for time, severity, log and address. It opens only on the same computer. The address holds a secret that changes at each start. For a server, use an SSH tunnel: `ssh -L 8321:127.0.0.1:8321 USER@SERVER`, start the dashboard there with `--no-browser`, and open the address it prints.

**This file holds personal data**: account names, addresses, login times and log lines. Only your user can read it. Alerts and accounts that were not seen for a year are deleted. Without `--history` nothing is stored. Ask for permission before you collect this about other people.

## Alerts

Nothing is sent unless you use `--send-alerts` and set up a receiver in the settings file. Secrets come from environment variables:

| Variable | For |
|---|---|
| `LOG_WATCH_WEBHOOK_URL` | Slack, Discord or your own receiver |
| `LOG_WATCH_SMTP_USER`, `LOG_WATCH_SMTP_PASSWORD` | Email |

```bash
export LOG_WATCH_WEBHOOK_URL="https://..."
log-watch follow /var/log/auth.log -c config.toml --send-alerts
```

Alerts that come close together are sent as one message. Alerts hold addresses, account names and requested pages. Full log lines are left out unless you set `include_log_lines = true`.

## Measured results

The project makes its own sample logs, with every attack labelled, so the rules can be measured. These are the results for 20 made-up days, each with 26 clear attacks, 8 hard ones and 6 harmless things that look like attacks:

| Rule | Clear attacks found | Hard attacks found | False alarms |
|---|---|---|---|
| account-under-attack | 20/20 (100%) | - | 0 |
| app-error-spike | 20/20 (100%) | - | 0 |
| blocked-requests | 20/20 (100%) | - | 0 |
| brute-force | 60/60 (100%) | 15/20 (75%) | 5 |
| database-login-failures | 20/20 (100%) | - | 0 |
| database-probing | 20/20 (100%) | - | 6 |
| injection-probe | 100/100 (100%) | 20/40 (50%) | 20 |
| password-spraying | 40/40 (100%) | 12/20 (60%) | 1 |
| path-scanning | 40/40 (100%) | 0/20 (0%) | 17 |
| path-traversal | 40/40 (100%) | 0/20 (0%) | 0 |
| sensitive-files | 40/40 (100%) | - | 0 |
| server-error-spike | 20/20 (100%) | - | 0 |
| slow-guessing | - | 20/20 (100%) | 15 |
| success-after-failures | 40/40 (100%) | 14/20 (70%) | 16 |
| unknown-users | 20/20 (100%) | - | 0 |
| web-error-spike | 20/20 (100%) | - | 0 |
| **All** | 520/520 (100%) | 81/160 (51%) | 80 |

- **Clear attacks** are what the rules were made for.
- **Hard attacks** are slow, small or hidden on purpose.
- **False alarms** are findings that match no attack. There were 80, or 4 per day.

What was missed:

- Page scans with one page every 5 to 30 seconds (20 of 20). The extra rule above is made for this.
- SQL injection that uses `||` instead of `OR` (20 of 20)
- `../` that was encoded three times (20 of 20)
- Spraying over only a few accounts (8 of 20)
- A guess that worked after 3 to 6 tries (6 of 20)
- Guessing with 8 to 14 tries, close to the limit (5 of 20)

What gave false alarms:

- A script that still used an old password (20)
- A search for "student union select committee" (20)
- A search engine following dead links (17)
- Real people who forgot a password and then got in (11)
- A developer who made mistakes while typing SQL (6)
- A whole office behind one address (6)

The rules that learn need more than one day. These are the results for 20 made-up periods of 45 days, with ten people each:

| Rule | Clear attacks found | Hard attacks found | False alarms |
|---|---|---|---|
| unusual-address | 60/60 (100%) | 0/20 (0%) | 20 |
| unusual-hour | 20/20 (100%) | - | 41 |
| **All** | 80/80 (100%) | 0/20 (0%) | 61 |

Each period has about three false alarms: a person on a trip (two alerts) and a person who works late once. The missed attack used the account of someone who is always on the move, which gets no network alerts on purpose.

**Read these numbers with care.** The same project made the sample logs and the rules, so 100% only shows that the rules do what they were made to do. It does not predict results on a real server. Two rules came after an earlier measurement had shown what was missed: SQL comments used as spaces, and slow guessing. They raised the hard result from 26% to 51%.

To measure again:

```bash
python -m log_watch.evaluate --runs 20
```

Speed: 1.2 million web log lines (195 MB) took 14 seconds on an Apple silicon Mac and used about 40 MB of memory. The file was one sample day repeated 200 times, so real logs with more variety may be slower.

## Log text is not trusted

Attackers choose part of what is written to a log, such as the user name or the web address. So:

- Control and hidden characters are shown as codes. They cannot change your terminal.
- The HTML report escapes all text, has no scripts, and forbids them with a content security policy.
- Chat messages cannot mention people or hold working links.
- A user name that imitates a log line cannot change which address is reported.
- Search patterns are tested with hostile text, so one request cannot make them slow.
- Long lines are cut, and each rule remembers a limited number of addresses.

## Known limits

- It sees only what is in the logs. Data sent in a form (POST) is not in an access log, so attacks there are invisible.
- An attempt is not a break-in. Look at the status code and the page before you decide.
- If Odoo runs behind a proxy without proxy mode, all logins seem to come from the proxy. Turn on `proxy_mode` first.
- Odoo writes the login name as it was typed. A name with a line break could add a fake line to the Odoo log.
- Odoo does not say if an account exists, so `unknown-users` works only for SSH.
- The `unusual` rules compare hours in UTC, so a change to summer time moves them by one hour. That is within their limit.
- Someone who has the password and uses it from the usual network at a usual time looks normal.
- PostgreSQL is read in its text format with the default line prefix or the one of Debian and Ubuntu, not as CSV or JSON.
- The nginx error log and PostgreSQL 16 were checked with real servers. Caddy was checked only against its documented format.
- Attempts are counted per address. An attacker with many addresses (easy with IPv6) can stay below most limits.
- SSH and web logins are counted apart.
- `follow` starts at the end of a file and does not remember its place. Lines written while it is stopped are missed; use `scan` for those.
- It was tested on macOS and Linux, not on Windows.
- The Odoo format was checked against the Odoo 19 source code. Older versions are supported from their known format but were not tested with real logs.

## Run it in Docker on a server

Mount the folder, not a single file, or log rotation cannot be seen. The container runs as a normal user, so give it the group that may read logs (on Debian and Ubuntu this is `adm`, usually number 4):

```bash
docker run -d --name log-watch --read-only --cap-drop ALL --group-add 4 \
  -v /var/log:/logs:ro log-watch follow auth.log nginx/access.log
```

To use `--history` in Docker, also mount a folder that user 10001 may write to, for example `-v /srv/log-watch:/data`, and add `--history /data/history.db`.

## Develop

```bash
python3 -m venv .venv
.venv/bin/pip install -e ".[dev]"
.venv/bin/pytest
.venv/bin/ruff check src tests
.venv/bin/mypy
```

New sample logs: `python -m log_watch.samples my-folder --seed 7`

## License

[MIT](LICENSE)
