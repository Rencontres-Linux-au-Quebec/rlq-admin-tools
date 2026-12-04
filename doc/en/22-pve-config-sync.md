# pve-config-sync.py - common files of /etc/default from the Proxmox host to every guest

Run it **on the Proxmox host**, as root. It sends the common configuration files of `/etc/default` of the host to every LXC container and VM:

* a file **missing** in a guest is installed (same content, same mode: a file in mode 600 stays private);
* a file that **exists** is **merged**: the entries of the host that the guest does not have are added at its end (a `KEY=value` line by its key, a line of a list such as `nginx-tools-white-list.conf` by its address); the values of the guest are kept (database name, local settings);
* `--force` replaces the file of the guest by the one of the host instead.

Every changed file is kept first as `FILE.bak-YYYYMMDD-HHMMSS` in the guest, and every change goes to `/var/lib/pve-config-sync/history.tsv` (`--history`). Containers are reached with `pct exec`, VMs with the QEMU guest agent (`qm set ID --agent enabled=1` and the `qemu-guest-agent` package in the VM). Stopped guests, templates and Windows VMs are left out, with the reason.

When the white list, the places, the bots or the CMS list changed in a guest, `APPLY_COMMAND` (default `nginx-hardening.sh --update --yes`) is run there so that nginx and fail2ban use them; `--no-apply` skips it.

```bash
pve-config-sync.py                         # what would change in each guest, then the question
pve-config-sync.py --check                 # report only (exit code 1 when a guest lacks something)
pve-config-sync.py --diff --guests 105     # the differences, secret values hidden
pve-config-sync.py --force --files nginx-tools-white-list.conf --guests 105,433
pve-config-sync.py --install-timer         # every day at 04:41, without a question
```

Configuration: `/etc/default/pve-config-sync.conf` then `~/.pve-config-sync.conf`. Important keys: `FILES` (what is sent), `GUESTS` and `EXCLUDE` (where), `APPLY_COMMAND`.

{{HELP}}
