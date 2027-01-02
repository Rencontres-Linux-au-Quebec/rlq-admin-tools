# New server, or check of a server: `--first-setup`

In short: install the software if there is one (BigBlueButton, Odoo, YunoHost or Proxmox), clone the suite, then run **`rlq.sh --first-setup`**. The command works on **any Linux**. The program recognizes the server, shows the state of each step, then does those that are missing, one question for each. On a server already set up, the same command is a **check**.

## Before

1. The software, if there is one, already works (for BigBlueButton: `bbb-install.sh`, then `bbb-conf --check`). Our programs add rules to its own: they need its files.
2. An SSH key is installed for your account.
3. You know your public IP address: it goes into the white list, before any automatic ban.

## The commands

```bash
sudo apt-get install -y git
sudo git clone https://github.com/Rencontres-Linux-au-Quebec/rlq-admin-tools.git /opt/rlq-admin-tools
sudo /opt/rlq-admin-tools/rlq.sh --first-setup
```

A step already done is skipped: the command can be run again after an interruption, or as a check. Without a terminal or without root, it only shows the list.

## A plain Linux

Without BigBlueButton, Odoo, YunoHost or Proxmox, only the common steps are shown: update from GitHub, PATH and aliases, completion, configuration, white list, system and installed services. The CrowdSec list and the attack report are optional. If one of the four programs is installed later, run the command again: its steps are added.

`system-hardening.sh --update` only accepts Debian 12 and later, Ubuntu 20.04 and later and Proxmox VE 9, and the CrowdSec list needs `apt-get`. Elsewhere (Fedora, Arch, etc.), these two steps are marked "not available on this system": they are neither asked nor counted.

## Checking a server already set up

```bash
sudo /opt/rlq-admin-tools/rlq.sh --first-setup --check
```

Nothing is asked, nothing is changed. Exit code: 0 when everything is in place, 1 when something remains. One server at a time, development first.

| Mark | Meaning |
|---|---|
| `[OK]` | in place; for a timer: installed, started, and its last run did not fail |
| `[TODO]` | missing: the command is written below |
| `[ATTN]` | in place, but to run again (program newer than the last `--update`, settings or nginx files changed since, timer stopped) or to read (failure, alert found) |
| `[--]` | optional step that is missing, or not available on this system: not counted |
| `[?]` | cannot be read without root, or cannot be checked now (no answer from GitHub): not counted |

For `system-hardening.sh` and `nginx-hardening.sh`, the proof is the trace left by their last `--update` (`/var/lib/nginx-tools/updates/`): the same as the UPD-SYS and UPD-NGX indicators of `app-log-live.py`.

## What each step does

The same commands, to run by hand in this order if you prefer:

| Step | Command (root, in `/opt/rlq-admin-tools`) | Servers | What stays in place |
|---|---|---|---|
| Update | `rlq.sh --fetch`, when GitHub has a newer version; `--first-setup` then goes on with the updated programs | all | the last commit of `main`; the hash is followed by the local date and time of the commit, then by the number and the title of the pull request (program and version). With local changes, nothing is run: commit or copy them first |
| PATH and aliases | `rlq.sh --install` | all | `/etc/profile.d/rlq-admin-tools.sh`, and a block in `/etc/zsh/zshrc` when zsh is installed (zsh does not read `/etc/profile.d`) |
| Completion | `rlq.sh --install-completions` | all | `/etc/bash_completion.d/` and `/usr/local/share/zsh/site-functions/`; `rlq.sh --fetch` run by root keeps them up to date (open a new session) |
| Configuration | `rlq.sh --config-merge` | all | `/etc/default/*.conf` |
| White list | by hand, or asked by `--first-setup`, which proposes the address of your SSH session or, without SSH or from the local network, your public address (`ifconfig.me`) | all | `/etc/default/nginx-tools-white-list.conf` |
| System | `system-hardening.sh --update` | all | security updates, auditd, AIDE, fail2ban, timer `system-hardening-notify` |
| nginx | `nginx-hardening.sh --update` | BigBlueButton, Odoo, YunoHost | security rules, jail of the probes, logs 6 months, mail relay (asked) |
| CrowdSec | `sync-crowdsec-blocklist.sh`, then `sync-crowdsec-blocklist.sh --install-cron` | all (optional on a plain Linux) | `/etc/cron.d/sync-crowdsec-blocklist` |
| ufw | `sync-crowdsec-blocklist.sh --ufw-hook` | BigBlueButton | block in `/etc/ufw/after.init` |
| Expired bans | `nginx-log-audit.sh --unban-expired --yes --no-prompt` | BigBlueButton, Odoo, YunoHost | `/etc/cron.d/nginx-log-audit-expiry`, every day at 04:23 |
| Monitoring | `web-monitor.py --install-timer --interval-hours 1` | BigBlueButton, Odoo, YunoHost | timer `web-monitor`, every hour |
| Backup of Odoo | `odoo-backup.sh --install-timer` | Odoo | timer `odoo-backup`; `[ATTN]` until `REMOTE` (copy outside the server) is set |
| Warm-up | `odoo-warmup.py --install-service` | Odoo | `odoo-warmup-NAME.service` |
| Live log | `app-log-live.py --install-service` | BigBlueButton, Odoo, Proxmox, YunoHost | `app-log-live.service` |
| Watch of the host | `pve-watch.py --install-timer` | Proxmox | timer `pve-watch`, every 15 minutes |
| Daily collection | `collect-daily-to-send.sh --setup`, then `collect-daily-to-send.sh --install-timer` | Proxmox | timer `collect-daily-to-send` |
| Backup of the guests | in the Proxmox interface | Proxmox | `/etc/pve/jobs.cfg` |
| Installed services | the command shown (`--install-timer` or `--install-service` of the program) | all | each systemd service of the suite has the settings that its program would write today; also checked after `rlq.sh --fetch` |
| Optional: attack report | `attack-daily-report.py --enable-hourly` | BigBlueButton, Odoo, YunoHost, plain Linux | timer `attack-daily-report-hourly` |
| Optional: health of the host | `host-perf-audit.py --install-timer` | Proxmox | timer `host-perf-audit-health` |
| Optional: shared bans | `pve-ban-sync.py --install-timer` | Proxmox | timer `pve-ban-sync`, report only until `APPLY=yes` is set |
| Optional: host events | `glances-events.py --install-service` | Proxmox | `glances-events.service` |
| Optional: guest configuration | `pve-config-sync.py --install-timer` | Proxmox | timer `pve-config-sync` |
| Optional: nightly update | `pve-nightly-update.py --install-timer` | Proxmox | timer `pve-nightly-update` (automatic updates) |
| Optional: collection analysis | `collect-all-advise.sh --install-timer` | Proxmox | timer `collect-all-advise` |
| Optional: Tailscale certificate | `pve-watch.py --tailscale-setup` | Proxmox with Tailscale | timer `pve-watch-cert` |
| Optional: attack report every day | `attack-daily-report.py --enable-daily` | all | timer `attack-daily-report-daily` |
| Optional: clean stop of Odoo | `odoo-update-module.sh --install-service` | Odoo | `odoo-wait-low-activity.service` |

The firewall stays the one of each server: `iptables` for Odoo, `ufw` for BigBlueButton, the one of YunoHost for YunoHost. Never install `iptables-persistent` on BigBlueButton or YunoHost, nor `ufw` on Odoo.

The timer of `pve-config-sync.py` is not proposed: it would change every guest on the same day, without going through development first. `pve-watch.py` already reports the common files that are late.

## After, on a BigBlueButton server

```bash
bbb-conf --check
systemctl list-timers web-monitor.timer system-hardening-notify.timer
sudo /opt/rlq-admin-tools/sync-crowdsec-blocklist.sh --status
sudo /opt/rlq-admin-tools/web-monitor.py --dry-run
```

Then hold a test meeting: microphone, camera and screen sharing. After each `bbb-install.sh`, check with `rlq.sh --first-setup --check` (see [Upgrading BigBlueButton](39-bbb-upgrade.md)).

## After, on the Proxmox host

Only if the server is a virtual machine of this host. `NNN` is its number.

1. Guest agent, in the VM: `sudo apt-get install -y qemu-guest-agent`, then enable it in the options of the VM.
2. Collect account, in the VM, with the public key of the account of the host: `sudo /opt/rlq-admin-tools/system-hardening.sh --update --collect-account NAME --collect-key FILE`.
3. Common files of `/etc/default`, from the host: `sudo /opt/rlq-admin-tools/pve-config-sync.py --guests NNN`.
4. Check that the collection sees it: `sudo /opt/rlq-admin-tools/collect-all-advise.sh`. If its address is not found, write `VM_HOST_NNN=ADDRESS` in `/etc/default/collect-all-advise.conf`.
5. Add the guest to the backup job of Proxmox.
