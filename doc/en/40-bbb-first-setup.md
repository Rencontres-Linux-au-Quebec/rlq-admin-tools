# New BigBlueButton server

In short: install BigBlueButton, clone the suite, then run **`rlq.sh --first-setup`**. The program shows the steps, then does those that remain, one question for each.

## Before

1. BigBlueButton already works (`bbb-install.sh`, then `bbb-conf --check`). Our programs add rules to its own: they need its files.
2. An SSH key is installed for your account.
3. You know your public IP address: it goes into the white list, before any automatic ban.

## The commands

```bash
sudo apt-get install -y git
sudo git clone https://github.com/Rencontres-Linux-au-Quebec/rlq-admin-tools.git /opt/rlq-admin-tools
sudo /opt/rlq-admin-tools/rlq.sh --first-setup
```

A step already done is skipped: the command can be run again after an interruption, or as a check. Without a terminal or without root, it only shows the list.

## What each step does

The same commands, to run by hand in this order if you prefer:

| Step | Command (root, in `/opt/rlq-admin-tools`) | What stays in place |
|---|---|---|
| 1. PATH and aliases | `rlq.sh --install` | `/etc/profile.d/rlq-admin-tools.sh` |
| 2. Completion | `rlq.sh --install-completions` | `/etc/bash_completion.d/` |
| 3. Configuration | `rlq.sh --config-merge` | `/etc/default/*.conf` |
| 4. White list | by hand, or asked by `--first-setup` | `/etc/default/nginx-tools-white-list.conf` |
| 5. System | `system-hardening.sh --update` | security updates, auditd, AIDE, fail2ban, timer `system-hardening-notify` |
| 6. nginx | `nginx-hardening.sh --update` | security rules, jail of the probes, logs 6 months, mail relay (asked) |
| 7. CrowdSec | `sync-crowdsec-blocklist.sh`, then `sync-crowdsec-blocklist.sh --install-cron` | `/etc/cron.d/sync-crowdsec-blocklist`, every hour |
| 8. ufw | `sync-crowdsec-blocklist.sh --ufw-hook` | block in `/etc/ufw/after.init` |
| 9. Expired bans | `nginx-log-audit.sh --unban-expired --yes --no-prompt` | `/etc/cron.d/nginx-log-audit-expiry`, every day at 04:23 |
| 10. Monitoring | `web-monitor.py --install-timer --interval-hours 1` | timer `web-monitor`, every hour |

The firewall stays `ufw`, the one of BigBlueButton: never install `iptables-persistent` on this server.

## After, on this server

```bash
bbb-conf --check
systemctl list-timers web-monitor.timer system-hardening-notify.timer
sudo /opt/rlq-admin-tools/sync-crowdsec-blocklist.sh --status
sudo /opt/rlq-admin-tools/web-monitor.py --dry-run
```

Then hold a test meeting: microphone, camera and screen sharing. After each `bbb-install.sh`, run `nginx-hardening.sh --update` again (see [Upgrading BigBlueButton](39-bbb-upgrade.md)).

## After, on the Proxmox host

Only if the server is a virtual machine of this host. `NNN` is its number.

1. Guest agent, in the VM: `sudo apt-get install -y qemu-guest-agent`, then enable it in the options of the VM.
2. Collect account, in the VM, with the public key of the account of the host: `sudo /opt/rlq-admin-tools/system-hardening.sh --update --collect-account NAME --collect-key FILE`.
3. Common files of `/etc/default`, from the host: `sudo /opt/rlq-admin-tools/pve-config-sync.py --guests NNN`.
4. Check that the collection sees it: `sudo /opt/rlq-admin-tools/collect-all-advise.sh`. If its address is not found, write `VM_HOST_NNN=ADDRESS` in `/etc/default/collect-all-advise.conf`.
5. Add the guest to the backup job of Proxmox.
