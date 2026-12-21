# sync-crowdsec-blocklist.sh - CrowdSec community blocklist at the firewall

Downloads the CrowdSec community list and loads it into **two ipsets** (`crowdsec-blocklist-v4`, `-v6`) dropped by the firewall (iptables rules or a `ufw` hook). It does not need the CrowdSec agent.

* **Atomic loading** with `ipset swap`: the set is never empty or partial; nginx is not reloaded.
* **Protection against a truncated list**: `--min-ips` refuses a list smaller than expected; the previous set stays in place.
* **Trusted addresses are never blocked** (white list, `[protected]` places).
* Run from cron (`--install-cron --cron-hours N`) and survive `ufw reload` with `--ufw-hook`.

```bash
sync-crowdsec-blocklist.sh --dry-run          # download and analyse, change nothing
sync-crowdsec-blocklist.sh                    # synchronise now
sync-crowdsec-blocklist.sh --install-cron --cron-hours 6 --ufw-hook
sync-crowdsec-blocklist.sh --status           # last sync, current failure, size, protected IPs
sync-crowdsec-blocklist.sh --blocked --top 20 # addresses actually dropped (firewall counters)
sync-crowdsec-blocklist.sh --uninstall-cron        # remove cron, rules and ipsets
```

`app-log-live.py` marks addresses present in these sets as `[banned: CrowdSec]` (a `nomatch` entry is an exception). At every synchronisation, the packets dropped since the previous one are appended to `/var/lib/sync-crowdsec-blocklist/blocked-daily.tsv` (date, packets, addresses): `attack-daily-report.py` reads it for its column `fw_blocked`, the packets blocked at the firewall each day.

> **Source**: by default, the list comes from a third-party, unofficial GitHub repository (`Y3ll0w/CrowdSec-CAPI-Decisions`), not from the official CrowdSec API. It is neither pinned by hash nor signed. The guards (`--min-ips`, `--max-drop`, exclusion of CDNs and private ranges) limit the damage, but no upward cap exists yet: a compromised list could block many addresses at once. For another source, use `--source`.

## Proxmox host (1.48)

The same list protects the host itself: SSH and the web interface (port 8006). The traffic to the containers and VMs is not filtered here; each machine keeps its own list.

```bash
sudo sync-crowdsec-blocklist.sh --install-cron --cron-hours 6
sudo sync-crowdsec-blocklist.sh --status
```

- `iptables-persistent` is never installed on the host: it would also save the chains of the Proxmox firewall. At boot, the `@reboot` entry of the cron restores the sets and the rules.
- The DROP rule is put before the jump to `PVEFW-INPUT` (Proxmox firewall) and put back there at each synchronisation: a packet accepted by the Proxmox firewall would never reach a rule placed after it.
- Never blocked: the white list and the protected places (`/etc/default/nginx-tools-*.conf`, even without nginx), the addresses of the host, the other nodes of the cluster (`/etc/pve/corosync.conf`, `/etc/pve/.members`) and Tailscale (100.64.0.0/10).

## Options
<!-- AIDE:DEBUT -->
```text
Usage: sync-crowdsec-blocklist.sh [OPTION]...
Imports the CrowdSec community list into two ipsets (IPv4, IPv6) blocked at the firewall.

Options (in alphabetical order):
  --anonymize                  anonymizes what is displayed (IP addresses, emails, identifiers, tokens) with stable pseudonyms; key ANONYMIZE
  --blocked                    list IPs actually blocked (firewall counters)
  --changelog                  show the change log
  -c, --config FILE            configuration file to read ALONE (otherwise: /etc/default/sync-crowdsec-blocklist.conf, then ~/.sync-crowdsec-blocklist.conf;
                               keys: CRON_HOURS, LANGUAGE, MAX_DROP, MAX_RISE, MIN_IPS, SOURCE, STALE_DAYS, TOP, VERBOSE)
  --config-merge               rewrite the configuration file from the NEW default configuration, keeping its values (copy FILE.bak-YYYYMMDD-HHMMSS), then exit
  --cron-hours N               with --install-cron: interval in hours
  --dry-run                    download and analyse the list, change nothing
  -h, --help                   show this help and exit
  --install-cron               automatic synchronisation (cron file)
  --lang LANG                  display language: en or fr (default: from LC_ALL / LC_MESSAGES / LANG)
  --max-drop PCT               refuse a list smaller by more than PCT % than the last accepted one (default 50; 0 = no check)
  --max-rise PCT               refuse a list bigger by more than PCT % than the last accepted one (default 100; 0 = no check)
  --menu    interactive menu of the common operations (dialog if installed; terminal required)
  --min-ips N                  minimum accepted list size (protection against a truncated list)
  --report-err                 print at the end an error report to copy and paste (program, version, server,
                               failures, warnings); disables colours and interactive questions
  --source URL                 alternative list source
  --stale-days N               age beyond which the list is reported as stale
  --status                     status: last synchronisation, current failure, size, protected IPs
  --theme N                    color theme: 0 terminal colors (default), 1 dark background, 2 light background, 3 dark background high contrast, 4 light background high contrast (THEME in the configuration)
  --top N                      with --blocked: number of IPs shown
  --ufw-hook                   install the ufw hook (rules reinserted at every ufw reload)
  --ufw-hook-remove            remove the ufw hook
  --ufw-start                  (internal) called by the ufw hook
  --uninstall-cron                  remove cron, rules and ipsets
  -v, --verbose                show every command run
  --version                    show the version and exit
```
<!-- AIDE:FIN -->
