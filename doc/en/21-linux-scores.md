# linux-scores.py - daily health score of the Linux servers

`linux-scores.py` gives every Linux server (Proxmox host, LXC, VM) a **score from 100 % to 0 %, for each day**, computed from the
collected logs: Linux (syslog, auth.log, kern.log), fail2ban and nginx. With `--lynis`, it also runs `lynis audit system` on each
configured host and keeps the hardening index and the suggestions.

```bash
linux-scores.py --input /var/lib/collect-all-advise/linux-scores --html rapport.html   # scores from the collected logs
sudo linux-scores.py --lynis --install-lynis                                           # Lynis on every host in HOSTS
linux-scores.py --days 14 --lang en                                                    # last 14 days, English messages
```

## Input

`--input DIR`: one sub-folder per host (`proxmox1/log/...`, `105-odoo18/var/log/...`). A folder that holds a `log` or `var`
folder is read as one host. Rotated and compressed (`.gz`) files are read. Only the log folders are searched.

## Score

Each day starts at 100 points. Points are lost for:

| Cause | Penalty (capped) |
|---|---|
| HTTP 5xx answers (only from 20 requests) | 250 points per 100 % of 5xx, up to 25 |
| Attack requests (SQL injection families) | 3 per request, up to 30 |
| fail2ban bans | 3 per ban, up to 15 |
| Failed SSH logins | 1 per 20, up to 15 |
| System errors (out of memory, I/O errors, segfaults, failed units) | 5 per error, up to 20 |
| nginx 444 probes | 1 per 100, up to 10 |

A day that has no log of a host shows **n/d** (no data). A day with logs and no event shows 100. The last day of the logs can
be partial: its score then reflects only the hours present.

## Lynis

`--lynis` runs `lynis audit system --quick` on each host of `HOSTS` and stores `lynis-report.dat` in the output folder. The
hardening index is shown beside the daily scores; it does not change them. `--install-lynis` installs the `lynis` package when
it is missing, and is the only option that installs software. Without it, a missing Lynis is reported as `[FAIL]`.

## Output

- `scores.tsv`: one line per host and day (score, requests, 5xx, attacks, bans, SSH failures, system errors, 444 probes).
- `linux-scores.html`: a single file, no external resource. Summary, a section per host, the days with penalties, the attack
  families, the RDAP links of the attacking addresses, the banned addresses and the Lynis suggestions.

## Limits

- nginx rotates its logs about every 18 days: older days are not in the report unless the archives keep them.
- A clean score does not prove that an application is not injectable: only the PostgreSQL side (sqli-investigate, odoo-sql-maint) can show it.
- Syslog lines carry no year: the year comes from `YEAR` or `--year`.
- Penalties are a heuristic. They are visible in the code and in the report method; change them only with a changelog entry.

## Configuration

`/etc/default/linux-scores.conf`, then `~/.linux-scores.conf`, then the command line. See `linux-scores.conf.example`.
