# Upgrading BigBlueButton

In short: **`nginx-hardening.sh --update` is no longer required after `bbb-install.sh`**. Since version 2.186, BigBlueButton (BBB) itself puts back our only setting written in one of its files. Just check with `rlq.sh --first-setup --check`, which says if something is to be run again.

## Procedure

As root, with no meeting in progress: the installer restarts BBB.

1. **Is there anything new?** If nothing is displayed, the BBB packages are up to date and `bbb-install.sh` brings nothing (except a new Greenlight image, which this command does not check).

    ```bash
    apt update && apt list --upgradable 2>/dev/null | grep -i bbb
    ```

2. **Before**: record the reference state (versions and fingerprint of the files). If this step is forgotten, the comparison is made with the last `--update`.

    ```bash
    /opt/rlq-admin-tools/nginx-hardening.sh --update
    ```

3. **Upgrade BBB**, within the same series: `apt upgrade`, or `bbb-install.sh` with the same arguments as at installation (`-v jammy-300` for 3.0, `-v focal-270` for 2.7). Going from 2.7 to 3.0 requires another version of Ubuntu: it is a new installation.

4. **After**: check.

    ```bash
    /opt/rlq-admin-tools/rlq.sh --first-setup --check
    ```

    If the nginx step is `[ATTN]` (nginx files changed, for example by a new version of BBB), run `nginx-hardening.sh --update`: it shows what BBB changed, then checks nginx, the API, the HTML5 client, the home page and `bbb-conf --check`.

5. **Keycloak not configured**: with the `-k` option, the installer recreates and starts it on every run. Without a configuration, it can restart in a loop.

    ```bash
    docker update --restart=no keycloak
    docker stop keycloak
    ```

6. **Hold a test meeting**: microphone, camera and screen sharing. No program can check this for us.

`system-hardening.sh --update` is not needed after a BBB upgrade.

## What the installer keeps or erases

| Setting | File | After `bbb-install.sh` |
|---|---|---|
| Security rules (hidden files, PHP, WordPress refused) | `/etc/bigbluebutton/nginx/zz-nginx-hardening-security.nginx` | **Kept**: our own file, included by BBB |
| Bans of the probes | `/etc/fail2ban/jail.d/` and `filter.d/` | **Kept** |
| Rotation of the nginx logs | `/etc/logrotate.d/nginx` | **Kept**: file of the nginx package, checked on every run |
| Access log written by blocks (`combined buffer=64k flush=10s`) | `/etc/nginx/sites-available/bigbluebutton` | **Erased, then put back by itself**: block in `/etc/bigbluebutton/bbb-conf/apply-config.sh`, which the installer keeps and runs |
| HSTS added by hand | `/etc/haproxy/haproxy.cfg` | **Erased**, to be put back by hand only if step 10 reports it missing |

Forgetting step 4 opens no hole: the security rules and the bans stay in place. To see that the log is written by blocks: `grep access_log /etc/nginx/sites-available/bigbluebutton` must show `buffer=`. If the block is not in `apply-config.sh`, one `--update` puts it there.

## Why this setting is not in a file of ours

BBB declares the access log in its own `server` block. nginx cannot replace an `access_log` directive from another file at the same level: a second directive is added to the first one. Every request would then be written twice. The line of BBB must therefore be edited, and edited again after each installation: the block of `apply-config.sh` does it.

## HSTS

Step 10 of `nginx-hardening.sh` really queries the site. If it reports HSTS as present (`[OK]`), the warning about HSTS missing from HAProxy has no consequence: the header comes from elsewhere, for example Greenlight. In that case, do not add an HSTS line to HAProxy: it would replace the current header, and a shorter duration would weaken the protection.

## Harmless messages of the installer

- `ERROR: database "keycloakdb" already exists`: the database exists since a previous installation.
- `-w is deprecated`: the option can be removed, the firewall is installed by default.

## If something no longer works

To know whether our rules are the cause, remove them for a moment:

```bash
mv /etc/bigbluebutton/nginx/zz-nginx-hardening-security.nginx /root/
nginx -t && systemctl reload nginx
```

Try again, then put them back with `nginx-hardening.sh --update`. To ask for help, attach the result of `nginx-hardening.sh --update --report-err`.

If `--update` announces that a snapshot is ignored because it describes other file locations, there is nothing to do: the current run replaces it.
