# yunohost-check.sh - functional tests of the YunoHost applications

Checks that the applications of a YunoHost server answer. By default, the program queries each application **on the server itself**, connecting to 127.0.0.1 with the application's domain name. In external mode, it goes through the public addresses.

- **HTTP codes**: an application is alive if its code is in `EXPECT_CODES`.
- **Reference**: `--save` records the HTTP codes of each target; `--compare` reports what changed since.
- **Certificates** (external mode): failure if a certificate expires in fewer than `CERT_ALERT_DAYS` days.
- **Read only**: the program changes no application.

> **Rights**: the internal mode runs on the YunoHost server, preferably as root. The external mode queries the public addresses.

## Contents

- [Getting started](#getting-started)
- [Internal and external modes](#internal-and-external-modes)
- [Reference and comparison](#reference-and-comparison)
- [Exit codes](#exit-codes)
- [All options](#all-options)

## Getting started

```bash
sudo yunohost-check.sh                               # all tests, internal mode
sudo yunohost-check.sh --list /tmp/apps.tsv          # lists the applications (name, id, domain, path)
sudo yunohost-check.sh --save /var/lib/yc/ref.tsv    # records the HTTP codes as the reference
sudo yunohost-check.sh --compare /var/lib/yc/ref.tsv # reports the changes since the reference
```

## Internal and external modes

- **Internal** (`--internal`, default): each application is reached on 127.0.0.1, with its domain name. This tests the server without going through the Internet.
- **External** (`--external`): the targets come from a TSV file (`--targets`, produced by `--list`) and are reached by their public address. This is a visitor's view.

The delay per request is `--timeout N` (15 seconds by default, key `TIMEOUT`).

## Reference and comparison

```bash
sudo yunohost-check.sh --save ref.tsv        # overwrites the reference with the current codes
sudo yunohost-check.sh --compare ref.tsv     # reports what changed since the reference
```

Run `--save` right after a successful update: the next comparison will show the differences.

## Exit codes

| Code | Meaning |
|---|---|
| 0 | everything is OK |
| 1 | at least one failure |
| 2 | usage error, or unreadable file |

## Configuration

Files read, in this order (the last one wins): `/etc/default/yunohost-check.conf`, then `/root/.yunohost-check.conf`. The command line wins over both.

- `TIMEOUT`: delay per request, in seconds.
- `EXPECT_CODES`: HTTP codes considered alive (space-separated list).
- `CERT_ALERT_DAYS`: failure if a certificate expires in fewer than N days (external mode).

## All options

<!-- AIDE:DEBUT -->
```text
Usage: yunohost-check.sh [OPTION]...
Functional tests of the YunoHost applications. Default: internal mode, on the server.

Options (alphabetical order):
  --changelog                  show the change log of this program
  --compare FILE               compare the HTTP codes with those recorded by --save; report the changes
  -c, --config FILE            this configuration file ALONE (replaces the standard files)
  --config-merge               rewrite the configuration file from the NEW default configuration, keeping its values, then exit
  --external                   external mode: reach the applications by their public name (with --targets)
  -h, --help                   show this help
  --internal                   internal mode: reach the applications on 127.0.0.1 with their domain name (default)
  --lang LANG                  language of the messages: fr or en (key LANGUAGE)
  --list FILE                  write the list of the applications (TSV: name, id, domain, path), then exit
  --menu                       interactive menu of the common operations (dialog if installed; terminal required)
  --report-err                 error report to copy and paste at the end
  --save FILE                  record the HTTP code of each target (reference for --compare, overwritten)
  --targets FILE               TSV list (domain, path) for --external (written by --list)
  --theme N                    color theme: 0 terminal colors (default), 1 dark background, 2 light background, 3 dark background high contrast, 4 light background high contrast (key THEME)
  --timeout N                  time limit of each request in seconds (default: 15; key TIMEOUT)
  -v, --verbose                show each external command run (key VERBOSE)
  --version                    show the version of the program

  TIMEOUT          time limit of each request (seconds)
  EXPECT_CODES     HTTP codes considered alive (space-separated list)
  CERT_ALERT_DAYS  failure if the certificate expires in less than N days (external mode)

Exit codes: 0 everything is OK; 1 at least one failure; 2 usage or unreadable file.
```
<!-- AIDE:FIN -->
