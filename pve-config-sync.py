#!/usr/bin/env python3
# ========================================================================================================================
# Copyright (C) 2026 Services-Conseils Linux Inc.
# Copyright (C) 2026 Rencontres Linux au Quebec contributors
#
# This program is free software: you can redistribute it and/or modify it under the terms of the GNU Affero General Public
# License as published by the Free Software Foundation, either version 3 of the License, or (at your option) any later version.
# Full text: https://www.gnu.org/licenses/agpl-3.0.html
# ========================================================================================================================
#
# pve-config-sync.py - COMMON CONFIGURATION FILES of /etc/default, from the PROXMOX HOST to every LXC container and VM.
#   * A file missing in a guest is installed there (same content, same mode: a file in mode 600 stays private).
#   * A file that exists in a guest is MERGED: the entries of the host that the guest does not have (KEY=value lines, or the addresses of a
#     list such as nginx-tools-white-list.conf) are added at its end; the values of the guest are kept (database name, local settings).
#     --force: the file of the guest is replaced by the one of the host. Every changed file is kept first as old-cfg/FILE.bak-YYYYMMDD-HHMMSS.
#   * Reached through pct exec (containers) and the QEMU guest agent (VMs); stopped guests, templates and Windows VMs are left out.
#   * When a list of nginx-tools changed in a guest, the command that applies it there (APPLY_COMMAND, nginx-hardening.sh --update) is run.
#   * Every change is kept in /var/lib/pve-config-sync/history.tsv (--history).
# Configuration (common rule): /etc/default/pve-config-sync.conf THEN ~/.pve-config-sync.conf (the last one wins; keys APPLY_COMMAND, EXCLUDE, FILES, GUESTS,
# LANGUAGE, SOURCE, VERBOSE); -c/--config: that file ALONE; the command line takes priority.
#
#
# Usage:
#   pve-config-sync.py                      what would change in each guest, then the question (nothing written without a yes)
#   pve-config-sync.py --check              report only; exit code 1 when a guest lacks a file or entries of the host
#   pve-config-sync.py --diff --guests 105  the differences, file by file (secret values hidden)
#   pve-config-sync.py --yes                merge everywhere without a question (scheduled tasks)
#   pve-config-sync.py --force --files nginx-tools-white-list.conf --guests 105,433   the host wins for this file
#   pve-config-sync.py --install-timer      the merge every day (systemd timer)
#   --apply-command, --exclude, --history, --no-apply, --source, --lang, --verbose, --report-err, --version, --changelog
import argparse
import datetime
import difflib
import importlib.util
import json
import os
import re
import signal
import socket
import sys

__version__ = "1.7.20261230.132811"

SCRIPT_DIR = os.path.dirname(os.path.realpath(__file__))
SCRIPT_NAME = os.path.splitext(os.path.basename(__file__))[0]
CHANGELOG_FILE = os.path.join(SCRIPT_DIR, "CHANGELOG.md")
STATE_DIR = os.environ.get("PVE_CONFIG_SYNC_STATE_DIR", "/var/lib/pve-config-sync")
DEST_DIR = os.environ.get("PVE_CONFIG_SYNC_DEST", "/etc/default")      # the variable: tests only ({vmid} is replaced by the number of the guest)
DEFAULT_FILES = ("app-default.conf", "nginx-tools-white-list.conf", "nginx-tools-ip-location.conf", "nginx-tools-mail.conf", "nginx-tools-bot-exempt.conf",
                 "nginx-tools-cms.conf", "app-health-check.conf")
# 1.3: files that mix common settings and settings of ONE server (database, public name, test password): only these keys are sent, never the whole file.
PARTIAL_FILES = {"app-health-check.conf": ("NOTIFY_EMAIL_FROM", "NOTIFY_EMAIL_TO", "NOTIFY_NTFY_URL", "NOTIFY_WEBHOOK_URL",
                                           "SMTP_HOST", "SMTP_PASSWORD", "SMTP_PORT", "SMTP_SECURITY", "SMTP_USER")}
APPLY_FILES = {"nginx-tools-white-list.conf", "nginx-tools-ip-location.conf", "nginx-tools-bot-exempt.conf", "nginx-tools-cms.conf"}
DEFAULT_APPLY_COMMAND = "/opt/rlq-admin-tools/nginx-hardening.sh --update --yes"
SECRET_RE = re.compile(r"(PASS|TOKEN|SECRET|API_KEY|KEY|WEBHOOK|NTFY)\w*\s*=", re.I)
MARK_FILE = os.environ.get("PVE_CONFIG_SYNC_MARK", "/var/lib/nginx-tools/updates/config-sync.json")      # 1.3, in the guest; the variable: tests only
UNIT = "pve-config-sync"
VERBOSE = False


def _start():
    try:
        spec = importlib.util.spec_from_file_location("_i18n", os.path.join(SCRIPT_DIR, "apps", "_i18n.py"))
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module.demarrer(SCRIPT_DIR, SCRIPT_NAME, "PVE_CONFIG_SYNC_LANG", ("_pve",))
    except Exception:
        return None


I18N = _start()
if I18N:
    print, input = I18N.print, I18N.input          # noqa: A001 - every displayed text goes through the translator


def _load_color():
    """Common option --color (apps/_color.py): when the colors are written; None when the module is missing (script copied alone)."""
    try:
        spec = importlib.util.spec_from_file_location("_color", os.path.join(SCRIPT_DIR, "apps", "_color.py"))
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module
    except Exception:
        return None


COLOR_MODULE = _load_color()


def colors_wanted(stream=None):
    """--color, NO_COLOR, COLOR of the configuration, then the terminal (rules in apps/_color.py)."""
    stream = stream or sys.stdout
    if COLOR_MODULE is not None:
        return COLOR_MODULE.enabled("pve-config-sync", stream)
    return stream.isatty() and not os.environ.get("NO_COLOR") and os.environ.get("TERM") != "dumb"


colors_wanted()              # the choice is given to the programs started (NGINX_TOOLS_COLOR_OUT)


def eprint(*args):
    print(*args, file=sys.stderr, flush=True)


def load_module(name):
    path = os.path.join(SCRIPT_DIR, "apps", name + ".py")
    if not os.path.isfile(path):
        return None
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


PVE = load_module("_pve")
SCHEMA_CONFIG = {"APPLY_COMMAND": ("apply_command", str), "EXCLUDE": ("exclude", str), "FILES": ("files", str), "GUESTS": ("guests", str),
                 "SOURCE": ("source", str), "VERBOSE": ("verbose", bool)}
COLOR = colors_wanted()


def color(code, text):
    return f"\x1b[{code}m{text}\x1b[0m" if COLOR else str(text)


TAGS = {"same": ("32", "[OK]   "), "install": ("36", "[ADD]  "), "merge": ("36", "[MERGE]"), "replace": ("33", "[FORCE]"), "local": ("0", "[i]    "),
        "error": ("31", "[FAIL] "), "skip": ("33", "[SKIP] ")}


def tag(action):
    code, text = TAGS[action]
    return color(code, text)


# ---------------------------------------------------------------------------------------------------------------- what to do with one file
def entry_id(line):
    """Identity of an active line: "key:NAME" for KEY=value, "entry:FIRST-WORD" for a list (an address, a name); None for a comment or a blank line."""
    s = line.strip()
    if not s or s.startswith("#"):
        return None
    m = re.match(r"([A-Za-z_][A-Za-z0-9_]*)\s*=", s)
    if m:
        return "key:" + m.group(1)
    word = s.split("#", 1)[0].split()
    return "entry:" + word[0].lower() if word else None


def missing_lines(host_text, guest_text):
    """The active lines of the host whose key (or address) the guest does not have, in the order of the host, each once."""
    present = {entry_id(l) for l in guest_text.splitlines()} - {None}
    res, seen = [], set()
    for line in host_text.splitlines():
        i = entry_id(line)
        if i and i not in present and i not in seen:
            res.append(line.rstrip())
            seen.add(i)
    return res


def key_values(text, keys):
    """{KEY: value} of these keys only, the last line of each key wins (rule of apps/_config.py); an empty value counts as absent."""
    res = {}
    for line in text.splitlines():
        m = re.match(r"\s*([A-Za-z_][A-Za-z0-9_]*)\s*=(.*)", line)
        if m and m.group(1).upper() in keys:
            value = re.sub(r"(^|\s+)#.*$", "", m.group(2)).strip().strip("\"'")
            res.pop(m.group(1).upper(), None)
            if value:
                res[m.group(1).upper()] = value
    return res


def plan_partial(name, host_text, host_mode, state, guest_text, guest_mode):
    """1.3: plan of a file of PARTIAL_FILES: the common keys that the guest does not have (or has empty) are added; a value of the guest is never changed."""
    if state == "error":
        return "error", f"unreadable in the guest: {guest_text}", None, ""
    if state == "missing":
        return "local", "absent in this guest: not installed (settings of one server: app-health-check.py --create-config there)", None, ""
    ours, theirs = key_values(host_text, PARTIAL_FILES[name]), key_values(guest_text, PARTIAL_FILES[name])
    if theirs.get("SMTP_HOST") and theirs["SMTP_HOST"] != ours.get("SMTP_HOST"):      # another mail relay: the login of ours must never be sent to it
        ours = {k: v for k, v in ours.items() if not k.startswith("SMTP_")}
    lines = [f'{k}="{v}"' if re.search(r"\s|#", v) else f"{k}={v}" for k, v in ours.items() if k not in theirs]
    if lines:
        return "merge", f"{len(lines)} common keys missing ({', '.join(k for k in ours if k not in theirs)}): will be added at the end", lines, stricter(host_mode, guest_mode)
    return "same", "common keys present", None, ""


def merged_text(guest_text, lines, host):
    stamp = datetime.datetime.now().strftime("%Y-%m-%d %H:%M")
    text = guest_text if guest_text.endswith("\n") or not guest_text else guest_text + "\n"
    return text + f"\n# Added by pve-config-sync.py on {stamp} from the Proxmox host {host} (the lines above are kept):\n" + "\n".join(lines) + "\n"


def stricter(host_mode, guest_mode):
    """The mode to keep: the one of the guest, unless the host is more private (a file in 600 on the host never becomes readable by all)."""
    try:
        h, g = int(host_mode, 8), int(guest_mode or host_mode, 8)
    except ValueError:
        return host_mode or "644"
    return f"{h & g:o}" if h & 0o077 != g & 0o077 else f"{g:o}"


def settings_lines(text):
    """1.6: the lines that count: without the blank lines and the lines that are only a comment (a commented key is a default value)."""
    return [line.strip() for line in text.splitlines() if entry_id(line)]


def plan_file(name, host_text, host_mode, state, guest_text, guest_mode, force):
    """(action, detail, new text, mode). Actions: same, install, merge, replace, local, error."""
    if state == "error":
        return "error", f"unreadable in the guest: {guest_text}", None, ""
    if state == "missing":
        return "install", f"missing: will be installed (mode {host_mode})", host_text, host_mode
    if guest_text.strip() == host_text.strip():
        return "same", "identical", None, ""
    if force:
        return "replace", "differs: will be REPLACED by the file of the host (--force; the old one kept as .bak)", host_text, stricter(host_mode, guest_mode)
    if settings_lines(guest_text) == settings_lines(host_text):
        return "same", "same settings (only comments differ)", None, ""
    lines = missing_lines(host_text, guest_text)
    if lines:
        return "merge", f"{len(lines)} entries of the host missing: will be added at the end (local values kept)", lines, stricter(host_mode, guest_mode)
    return "local", "differs, every entry of the host is there (local values kept)", None, ""


def masked(line):
    """A line of a diff with the value of a password, a token or a key hidden."""
    m = SECRET_RE.search(line)
    return line[:m.end()] + "********" if m else line


# ---------------------------------------------------------------------------------------------------------------- history
def record(rows):
    """Appends (date, vmid, name, file, action, backup) to STATE_DIR/history.tsv; never an error."""
    path = os.path.join(STATE_DIR, "history.tsv")
    try:
        os.makedirs(STATE_DIR, mode=0o750, exist_ok=True)
        with open(path, "a", encoding="utf-8") as f:
            for r in rows:
                f.write("\t".join(re.sub(r"[\t\r\n]+", " ", str(x)) for x in r) + "\n")
        os.chmod(path, 0o640)
    except OSError as problem:
        eprint(f"WARNING: history not written ({path}): {problem}")


def show_history(days):
    path = os.path.join(STATE_DIR, "history.tsv")
    limit = (datetime.datetime.now() - datetime.timedelta(days=days)).strftime("%Y-%m-%d")
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            rows = [l.rstrip("\n").split("\t") for l in f if l[:10] >= limit]
    except OSError:
        rows = []
    print(f"\nCHANGES OF THE LAST {days} DAYS ({path})")
    if not rows:
        print("  none")
        return 0
    for r in rows:
        r += [""] * (6 - len(r))
        print(f"  {r[0]}  {r[1]:>5} {('(' + r[2] + ')'):<20} {r[3]:<34} {r[4]:<8}" + (f" backup {r[5]}" if r[5] else ""))
    return 0


# ---------------------------------------------------------------------------------------------------------------- the run
def host_files(source, names):
    """[(name, text, mode)] of the files of the list that exist on the host; [(name, reason)] of those left out."""
    found, absent = [], []
    for name in names:
        path = os.path.join(source, name)
        try:
            with open(path, encoding="utf-8") as f:
                text = f.read()
            found.append((name, text, f"{os.stat(path).st_mode & 0o777:o}"))
        except FileNotFoundError:
            absent.append((name, "not on the host"))
        except (OSError, UnicodeDecodeError) as problem:
            absent.append((name, f"unreadable on the host ({problem})"))
    return found, absent


def dest_path(vmid, name):
    return os.path.join(DEST_DIR.replace("{vmid}", str(vmid)), name)


def mark_part(read, todo, names):
    """1.4: with --files, only the files of the list change in the mark of each guest: the others stay as the last whole check left them."""
    for vmid, g in read.items():
        path = MARK_FILE.replace("{vmid}", str(vmid))
        state, text, _mode = PVE.read_file(vmid, g["kind"], path)
        try:
            old = json.loads(text) if state == "found" else None
            old["pending"] = [n for n in old["pending"] if n not in names] + todo[vmid]
        except (ValueError, KeyError, TypeError):            # never checked whole, or damaged: nothing to correct
            continue
        write_mark(vmid, g, old)


def mark(read, todo, host):
    """1.3: MARK_FILE in each guest of `read`: when it was checked and the files still to send."""
    for vmid, g in read.items():
        write_mark(vmid, g, {"checked": int(datetime.datetime.now().timestamp()), "host": host, "vmid": str(vmid), "pending": todo[vmid]})


def write_mark(vmid, g, data):
    """A failure is a warning: the files themselves are not concerned."""
    path = PVE.shell_quote(MARK_FILE.replace("{vmid}", str(vmid)))
    code, _out = PVE.exec_in(vmid, g["kind"], f'mkdir -p "$(dirname {path})" && printf "%s\\n" {PVE.shell_quote(json.dumps(data))} > {path}.new && chmod 644 {path}.new && mv {path}.new {path}', 60)
    if code != 0:
        print(f"  {tag('skip')} {vmid} ({g['name']}): result not written for app-log-live.py")


def sync(args):
    """Exit code: 0 nothing to do or all done, 1 a guest failed (or, with --check, a guest lacks something), 2 nothing done."""
    if PVE is None:
        eprint("ERROR: component apps/_pve.py missing: copy the whole rlq-admin-tools folder (apps/ included).")
        return 2
    names = [n for n in re.split(r"[\s,;]+", args.files or " ".join(DEFAULT_FILES)) if n]
    bad = [n for n in names if "/" in n or n.startswith(".")]
    if bad:
        eprint(f"ERROR: --files takes names of files of /etc/default, without a folder: {', '.join(bad)}")
        return 2
    source = args.source or "/etc/default"
    files, absent = host_files(source, names)
    host = socket.gethostname()
    print(f"\nCONFIGURATION FILES OF THE HOST {host} -> GUESTS (source {source}, " + ("check only" if args.check else "replace: --force" if args.force else "merge") + ")")
    print("  files: " + (", ".join(n for n, _t, _m in files) or "none"))
    for n, reason in absent:
        print(f"  {tag('skip')} {n}: {reason}")
    if not files:
        print("  Nothing to send: none of the files of the list exists on the host (key FILES, --files).")
        return 2
    info, state = PVE.guests(), PVE.statuses()
    if not info:
        eprint(f"ERROR: no guest found in {PVE.PVE_DIR}: run this program on the Proxmox host, as root.")
        return 2
    targets = PVE.select(args.guests, args.exclude, info, state)
    plans, failed, unreachable, bad_guests = [], 0, 0, set()
    for vmid, problem in targets:
        g = info.get(vmid, {"name": "?", "kind": "?"})
        who = f"{vmid} ({g['name']}, {g['kind']})"
        print(f"\n  {who}")
        if problem:
            print(f"    {tag('skip')} left out: {problem}")
            unreachable += 1
            continue
        for name, text, mode in files:
            st, guest_text, guest_mode = PVE.read_file(vmid, g["kind"], dest_path(vmid, name))
            if name in PARTIAL_FILES:
                action, detail, new, new_mode = plan_partial(name, text, mode, st, guest_text, guest_mode)
            else:
                action, detail, new, new_mode = plan_file(name, text, mode, st, guest_text, guest_mode, args.force)
            print(f"    {tag(action)} {name:<32} {detail}")
            if action == "error":
                failed += 1
                bad_guests.add(vmid)
            if args.diff and name in PARTIAL_FILES:                      # never the lines of one server
                for line in new or ():
                    print("      " + color("32", "+" + masked(line)))
            elif args.diff and st == "found" and action != "same":
                for line in list(difflib.unified_diff(guest_text.splitlines(), text.splitlines(), f"{vmid}:{dest_path(vmid, name)}", f"host:{source}/{name}", lineterm="", n=1))[:80]:
                    print("      " + color("31" if line.startswith("-") else "32" if line.startswith("+") else "0", masked(line)))
            if action in ("install", "merge", "replace"):
                plans.append((vmid, g, name, action, new, new_mode, guest_text if action == "merge" else ""))
    print()
    guests_changed = sorted({p[0] for p in plans}, key=lambda v: int(v) if v.isdigit() else 0)
    print(f"  Summary: {len(plans)} files to install or merge in {len(guests_changed)} guests" + (f", {failed} unreadable" if failed else "")
          + (f", {unreachable} guests left out" if unreachable else ""))
    # 1.3: the result left in each guest that was read, for app-log-live.py (UPD-CFG). With --files, only the files of that list are corrected in it.
    read = {v: info[v] for v, problem in targets if not problem and v not in bad_guests} if args.mark or not args.check else {}
    todo = {v: [p[2] for p in plans if p[0] == v] for v in read}
    part = "--files" in " ".join(sys.argv[1:])
    leave_mark = (lambda: mark_part(read, todo, [n for n, _t, _m in files])) if part else (lambda: mark(read, todo, host))
    if args.check:
        leave_mark()
        return 1 if plans or failed else 0
    if not plans:
        print("  Nothing to change.")
        leave_mark()
        return 1 if failed else 0
    if not args.yes:
        if not (sys.stdin.isatty() and sys.stdout.isatty()):
            print("  Not done: no terminal to confirm it (add --yes).")
            return 2
        try:
            answer = input(f"  Write these {len(plans)} files in {', '.join(guests_changed)} (each changed file kept first as .bak)? [y/N]: ").strip().lower()
        except EOFError:
            answer = ""
        if answer not in ("o", "oui", "y", "yes"):
            print("  Not done.")
            return 2
    stamp = datetime.datetime.now().strftime("%Y%m%d-%H%M%S")
    rows, to_apply = [], {}
    for vmid, g, name, action, new, mode, guest_text in plans:
        text = merged_text(guest_text, new, host) if action == "merge" else new
        ok, backup, message = PVE.write_file(vmid, g["kind"], dest_path(vmid, name), text, mode or "644", stamp)
        print(f"  {tag(action if ok else 'error')} {vmid} ({g['name']}): {name} " + (("written" + (f", old one kept: {backup}" if backup else "")) if ok else f"not written: {message}"))
        if ok:
            rows.append((datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"), vmid, g["name"], name, action, backup))
            if name in todo.get(vmid, ()):
                todo[vmid].remove(name)
            if name in APPLY_FILES:
                to_apply[vmid] = g
        else:
            failed += 1
    record(rows)
    leave_mark()
    command = (args.apply_command if args.apply_command is not None else DEFAULT_APPLY_COMMAND).strip()
    if to_apply and command and not args.no_apply:
        failed += apply_lists(to_apply, command)
    elif to_apply and command:
        print(f"  --no-apply: the lists changed in {', '.join(to_apply)} are taken into account at the next « {command} » in each.")
    return 1 if failed else 0


APPLY_DIR = "/var/tmp/pve-config-sync.d"   # 1.2: folder of the log of APPLY_COMMAND in a guest (root only)


def apply_lists(to_apply, command):
    """Runs APPLY_COMMAND in each guest whose nginx-tools lists changed, when its program is there. Returns the number of failures."""
    program = command.split()[0]
    failed = 0
    print(f"\n  The lists of nginx-tools changed: « {command} » in {', '.join(to_apply)}")
    for vmid, g in to_apply.items():
        # 1.2: the log goes to a root-only folder created fresh (not a fixed name in /tmp, where a symbolic link could be planted).
        code, out = PVE.exec_in(vmid, g["kind"], f"[ -x {PVE.shell_quote(program)} ] || {{ echo @@ABSENT; exit 0; }}; "
                                                 f"rm -rf {APPLY_DIR}; mkdir -m 700 {APPLY_DIR} || exit 1; {command} >{APPLY_DIR}/apply.log 2>&1; "
                                                 f"c=$?; tail -5 {APPLY_DIR}/apply.log; exit $c", 1800)
        if "@@ABSENT" in (out or ""):
            print(f"    {tag('skip')} {vmid} ({g['name']}): {program} is not there (nothing to apply in this guest)")
        elif code == 0:
            print(f"    {tag('same')} {vmid} ({g['name']}): applied")
        else:
            failed += 1
            print(f"    {tag('error')} {vmid} ({g['name']}): exit code {code}; end of its output (whole output in the guest: {APPLY_DIR}/apply.log):")
            for line in (out or "").strip().splitlines()[-5:]:
                print(f"      {line}")
    return failed


# ---------------------------------------------------------------------------------------------------------------- timer, changelog, entry point
def install_timer():
    if os.geteuid() != 0 and "PVE_TOOLS_SYSTEMD_DIR" not in os.environ:
        eprint("ERROR: --install-timer needs root.")
        return 2
    ok, where = PVE.install_timer(UNIT, "Merge of the common files of /etc/default from the Proxmox host into the guests",
                                  f"{sys.executable} {os.path.realpath(__file__)} --yes", "*-*-* 04:41:00", "pve-config-sync.py")
    if not ok:
        eprint(f"ERROR: timer not installed: {where}")
        return 1
    print(f"Timer installed and active: {where} (every day at 04:41): pve-config-sync.py --yes")
    print(f"Next run: systemctl list-timers {UNIT}.timer; journal: journalctl -u {UNIT}.service; changes: pve-config-sync.py --history")
    return 0


def uninstall_timer():
    if os.geteuid() != 0 and "PVE_TOOLS_SYSTEMD_DIR" not in os.environ:
        eprint("ERROR: --uninstall-timer needs root.")
        return 2
    PVE.uninstall_timer(UNIT)
    print(f"Timer removed: {UNIT}.timer")
    return 0


def changelog_section(path, key):
    """This program's section of CHANGELOG.md: from its '## <key>' heading up to the next '## ' heading."""
    with open(path, encoding="utf-8") as f:
        lines = f.read().splitlines()
    section, inside = [], False
    for line in lines:
        if line.startswith("## "):
            if inside:
                break
            inside = line[3:].strip() == key
            if inside:
                section.append(line)
        elif inside:
            section.append(line)
    return "\n".join(section) + "\n" if section else f"No changelog entry for {key} in {path}\n"


def show_changelog():
    signal.signal(signal.SIGPIPE, signal.SIG_DFL)
    try:
        text = changelog_section(CHANGELOG_FILE, "pve-config-sync.py")
    except OSError:
        print(f"Changelog not found: {CHANGELOG_FILE}", file=sys.stderr)
        return 1
    if colors_wanted():
        text = re.sub(r"(\d+\.\d+\.\d{8}\.\d{6})", "\x1b[1;36m\\1\x1b[0m", text)
    try:
        sys.stdout.write(text)
        sys.stdout.flush()
    except BrokenPipeError:
        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
    return 0


class SortedHelp(argparse.HelpFormatter):
    """Help options in ALPHABETICAL order (long name, without dashes)."""
    @staticmethod
    def _key(action):
        names = action.option_strings or [action.dest]
        return names[-1].lstrip("-").lower()

    def add_usage(self, usage, actions, groups, prefix=None):
        return super().add_usage(usage, actions if groups else sorted(actions, key=self._key), groups, prefix)

    def add_arguments(self, actions):
        return super().add_arguments(sorted(actions, key=self._key))


class LocalizedArgumentParser(argparse.ArgumentParser):
    """Fallback parser (apps/_i18n.py missing): options in alphabetical order, English messages."""
    def __init__(self, *args, **kwargs):
        kwargs.setdefault("formatter_class", SortedHelp)
        super().__init__(*args, **kwargs)



def apply_common_options(args, program, trace=False):
    """Common options --theme (apps/_theme.py) and, with trace, -v/--verbose (apps/_verbose.py). A missing module changes nothing."""
    import importlib.util

    def shared(name):
        spec = importlib.util.spec_from_file_location(name, os.path.join(SCRIPT_DIR, "apps", name + ".py"))
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module
    try:
        shared("_theme").install(getattr(args, "theme", None), program, getattr(args, "config", None))
    except (OSError, ImportError):
        pass
    if trace and getattr(args, "verbose", False):
        try:
            shared("_verbose").enable()
        except (OSError, ImportError):
            pass


# Entries of --menu (apps/_menu.py): options to run again, label, label (translated by lang/PROGRAM.fr.po), confirmation
MENU_ENTRIES = [
    (['--check'], 'Check the differences', 'Check the differences', False),
    (['--diff'], 'Show the detailed differences', 'Show the detailed differences', False),
    (['--history'], 'History of the synchronizations', 'History of the synchronizations', False),
    ([], 'Synchronize the configuration', 'Synchronize the configuration', True),
]


def main():
    global VERBOSE
    parser = (I18N.parser if I18N else LocalizedArgumentParser)(
        description="Installs the common configuration files of /etc/default of the Proxmox host in every LXC container and VM where they are missing, and merges "
                    "them where they exist (the entries of the host are added, the values of the guest are kept).")
    parser.add_argument("--apply-command", default=None, metavar="CMD",
                        help=f"Command run in a guest whose lists of nginx-tools changed (white list, places, bots, CMS) when its program is there; empty: none "
                             f"(default: {DEFAULT_APPLY_COMMAND}); key APPLY_COMMAND")
    parser.add_argument("--changelog", action="store_true", help="Show the change log")
    parser.add_argument("--color", choices=("auto", "always", "never"), default=None, metavar="WHEN",
                        help="Colors: auto = on a terminal only (default); always = in a pipe or a file as well (--color always | less -R); never = none (COLOR in the configuration file or in app-default.conf)")
    parser.add_argument("--check", action="store_true", help="Report only, write nothing; exit code 1 when a guest lacks a file or entries of the host (for pve-watch.py)")
    parser.add_argument("-c", "--config", metavar="FILE",
                        help="Configuration file to read ALONE (otherwise: /etc/default/pve-config-sync.conf, then the personal file .pve-config-sync.conf; "
                             "keys APPLY_COMMAND, EXCLUDE, FILES, GUESTS, LANGUAGE, SOURCE, VERBOSE)")
    parser.add_argument("--diff", action="store_true", help="Show the differences between each file of a guest and the one of the host (passwords, tokens and keys hidden)")
    parser.add_argument("--exclude", default=None, metavar="IDS", help="Guests never touched, by number: 120,430; key EXCLUDE")
    parser.add_argument("--files", default=None, metavar="LIST",
                        help="Names of the files of /etc/default to send (default: " + " ".join(DEFAULT_FILES) + "); key FILES")
    parser.add_argument("--force", action="store_true", help="Replace a file that differs by the one of the host (the old one kept as FILE.bak-DATE) instead of merging it")
    parser.add_argument("--guests", default=None, metavar="IDS", help="The containers and VMs, by number (101,105,433) or « all » (default: every running guest); key GUESTS")
    parser.add_argument("--history", nargs="?", type=int, const=30, default=None, metavar="DAYS", help="Show the changes made in the guests during the last DAYS days (default: 30), then exit")
    parser.add_argument("--install-timer", action="store_true", help="Install a systemd timer that merges every day at 04:41 (--yes), then exit (root)")
    parser.add_argument("--lang", choices=I18N.disponibles if I18N else ["en"], metavar="LANG", help="Display language: en or fr (default: from LC_ALL / LC_MESSAGES / LANG)")
    parser.add_argument("--mark", action="store_true",
                        help="With --check: leave the result in each guest, for the UPD-CFG indicator of app-log-live.py (always done when files are sent)")
    parser.add_argument("--no-apply", action="store_true", help="Do not run APPLY_COMMAND in the guests whose lists changed")
    parser.add_argument("--report-err", action="store_true", help="Print at the end an error report to copy and paste (program, version, server, failures, warnings)")
    parser.add_argument("--source", default=None, metavar="FOLDER", help="Folder of the files to send (default: /etc/default); key SOURCE")
    parser.add_argument("--uninstall-timer", action="store_true", help="Remove the timer of --install-timer, then exit")
    parser.add_argument("-v", "--verbose", action="store_true", help="Show each command run")
    parser.add_argument("--version", action="version", version=f"pve-config-sync.py version {__version__}")
    parser.add_argument("--yes", action="store_true", help="Write without a question (scheduled tasks)")
    if "--version" not in sys.argv[1:]:
        print(f"pve-config-sync.py v{__version__}")
    defaults, problems = I18N.defauts(parser, SCHEMA_CONFIG) if I18N else ({}, [])
    parser.add_argument("--config-merge", action="store_true",
                        help="Rewrite the configuration file from the NEW default configuration (example of the current language), keeping the values set in the file "
                             "read until now; the old file is copied first to FILE.bak-YYYYMMDD-HHMMSS (with -c: that file only). Then exit")
    parser.add_argument("--theme", type=int, choices=(0, 1, 2, 3, 4), default=None, metavar="N",
                        help="Color theme: 0 = the colors of the terminal (default); 1 = dark background; 2 = light background; 3 = dark background, high contrast; 4 = light background, high contrast (THEME in the configuration file or in app-default.conf)")
    parser.add_argument("--menu", action="store_true", help="interactive menu of the common operations (dialog if installed; terminal required)")
    args = parser.parse_args()
    apply_common_options(args, "pve-config-sync")            # common options --theme and -v/--verbose
    if args.menu:                                                            # common option --menu (apps/_menu.py)
        import importlib.util as _ilu
        _spec = _ilu.spec_from_file_location("_menu", os.path.join(SCRIPT_DIR, "apps", "_menu.py"))
        _menu = _ilu.module_from_spec(_spec)
        _spec.loader.exec_module(_menu)
        _menu.menu(os.path.abspath(__file__), sys.argv[1:], MENU_ENTRIES,
                   traduire=I18N.tr if I18N else None, langue=I18N.langue if I18N else "en",
                   configuration=_menu.configuration_de(SCRIPT_DIR, "pve-config-sync", sys.argv[1:]),
                   nom=f"pve-config-sync.py v{__version__}")
    if args.config and not os.path.isfile(args.config):
        parser.error(f"configuration file not found: {args.config}")
    if I18N:
        I18N.afficher_configuration(defaults, problems)
    if args.config_merge:                     # --config-merge (apps/_config.py fusionner, same rule for every program)
        sys.path.insert(0, os.path.join(SCRIPT_DIR, "apps"))
        import _config
        langue = getattr(I18N, "langue", None) or "fr"
        sys.exit(_config.fusionner_cli(SCRIPT_NAME, args.config, langue))
    if args.changelog:
        return show_changelog()
    VERBOSE = args.verbose
    if PVE is not None:
        PVE.VERBOSE = VERBOSE
    if args.history is not None:
        return show_history(max(1, args.history))
    if args.install_timer:
        return install_timer()
    if args.uninstall_timer:
        return uninstall_timer()
    if os.geteuid() != 0 and "PVE_TOOLS_PVE_DIR" not in os.environ:
        eprint("ERROR: this program needs root on the Proxmox host (pct exec, qm guest exec).")
        return 2
    return sync(args)


def protected_main():
    try:
        return main()
    except KeyboardInterrupt:
        print("\nInterrupted (Ctrl-C).", file=sys.stderr)
        return 130


def launch_with_report(function):
    """--report-err: paste-ready error report at the end of the run (apps/_rapport.py, if next to this file)."""
    arguments = sys.argv[1:]
    if "--report-err" in arguments and not {"-h", "--help", "--version", "--changelog"} & set(arguments):
        try:
            spec = importlib.util.spec_from_file_location("_rapport", os.path.join(SCRIPT_DIR, "apps", "_rapport.py"))
            module = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(module)
        except Exception as e:
            print(f"--report-err unavailable ({e}), normal run.", file=sys.stderr)
            return function()
        return module.lancer(function, os.path.basename(__file__), __version__, SCRIPT_DIR)
    return function()


if __name__ == "__main__":
    try:
        sys.exit(launch_with_report(protected_main))
    except BrokenPipeError:
        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
        sys.exit(0)
