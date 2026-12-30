#!/usr/bin/env python3
# ========================================================================================================================
# Copyright (C) 2026 Services-Conseils Linux Inc.
# Copyright (C) 2026 Rencontres Linux au Quebec contributors
#
# This program is free software: you can redistribute it and/or modify it under the terms of the GNU Affero General Public
# License as published by the Free Software Foundation, either version 3 of the License, or (at your option) any later version.
# Full text: https://www.gnu.org/licenses/agpl-3.0.html
# ========================================================================================================================
# _color.py - when the programs write colors (shared module, apps/): --color WHEN, COLOR=WHEN in a configuration file. Bash: apps/_color.sh.
#
"""Common option --color auto|always|never: one decision for every program (same rules in apps/_color.sh).

The first rule that applies wins:
  1. --color always or --color never on the command line (--color auto: the rules 3 and 6 only)
  2. the choice of the program that started this one, when both write to the SAME output (NGINX_TOOLS_COLOR_OUT)
  3. NO_COLOR set, or TERM=dumb: no color
  4. REPORT_ERR_COULEUR (bash programs only, --report-err: the output goes through tee, the real one has colors): colors
  5. COLOR of the configuration (reading order of apps/_config.py; with -c: that file ALONE). never: no color. always: colors on a terminal, and in a
     pipe that somebody started from a terminal (PROGRAM | less -R). A file, cron, a service, an e-mail, or an output that another program of the
     repository reads stay without color: only --color always writes the codes there.
  6. auto: colors on a terminal only

The error output follows the same rules, except that COLOR=always changes nothing there unless it is the same output (2>&1).
NGINX_TOOLS_COLOR_OUT = "DEVICE:INODE:WHEN": the output of the program that wrote it, and its choice. A child whose output is another one is being read
by its parent: the choice does not apply to it, nor COLOR=always.
"""
import functools
import os
import stat
import sys

__version__ = "1.0.20261230.132811"

WORDS = ("auto", "always", "never")
ENV_VARIABLE = "NGINX_TOOLS_COLOR_OUT"


def _word(text):
    text = str(text).strip().lower()
    return text if text in WORDS else None


def _config_value(path):
    """COLOR of a configuration file (the last one written), or None. The file is read, never executed; a missing file gives None."""
    value = None
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            for line in f:
                key, separator, text = line.strip().partition("=")
                if not separator or key.strip() != "COLOR":
                    continue
                value = text.split(" #", 1)[0].strip().strip("\"'") or None
    except OSError:
        return None
    return value


@functools.lru_cache(maxsize=None)
def _settings(program, argv, etc, home):
    """(--color of the command line, COLOR of the configuration): auto, always, never, or None. A wrong value of a file is reported once and ignored;
    a wrong --color is refused by the option parser of the program."""
    cli = explicit = None
    for i, a in enumerate(argv):
        following = argv[i + 1] if i + 1 < len(argv) else ""
        if a == "--color":
            cli = _word(following)
        elif a.startswith("--color="):
            cli = _word(a.split("=", 1)[1])
        elif a in ("-c", "--config"):
            explicit = following
        elif a.startswith("--config="):
            explicit = a.split("=", 1)[1]
    files = [explicit] if explicit else [f"{etc}/app-default.conf", f"{etc}/{program}.conf", f"{home}/.app-default.conf", f"{home}/.{program}.conf"]
    configured = None
    for path in files:
        value = _config_value(path)
        if value is None:
            continue
        if _word(value) is None:
            reported = sys.__dict__.setdefault("_color_reported", set())      # once per run, even when two modules load this file
            if path not in reported:
                reported.add(path)
                print(f"{path}: COLOR={value}: auto, always, never", file=sys.stderr)
            continue
        configured = _word(value)
    return cli, configured


def _identity(fd):
    try:
        s = os.fstat(fd)
    except OSError:
        return "-"
    return f"{s.st_dev}:{s.st_ino}"


def _tty(fd):
    try:
        return os.isatty(fd)
    except OSError:
        return False


def _pipe(fd):
    try:
        return stat.S_ISFIFO(os.fstat(fd).st_mode)
    except OSError:
        return False


def _decide(program, argv, fd, terminal, bash=False):
    """(colors?, choice to give to the programs started: auto, always or never)."""
    if argv is None:
        argv = sys.argv[1:]
    cli, configured = _settings(program, tuple(argv), os.environ.get("NGINX_TOOLS_ETC_DEFAULT", "/etc/default"), os.path.expanduser("~"))
    if cli in ("always", "never"):
        return cli == "always", cli
    # the value received at the start, kept once per process: enabled() writes ours in the environment, for the programs started
    parent, _, choice = sys.__dict__.setdefault("_color_parent", os.environ.get(ENV_VARIABLE, "")).rpartition(":")
    same = bool(parent) and parent == _identity(fd)
    if cli is None and same and choice in ("always", "never"):
        return choice == "always", choice
    if os.environ.get("NO_COLOR") or os.environ.get("TERM") == "dumb":
        return False, "auto"
    if bash and os.environ.get("REPORT_ERR_COULEUR"):
        return True, "always"
    if cli is None:
        if configured == "never":
            return False, "never"
        if configured == "always" and fd == 1 and (not parent or same) and (terminal or (_pipe(1) and (_tty(0) or _tty(2)))):
            return True, "always"
    return terminal, "auto"


def enabled(program, stream=None, argv=None):
    """True: PROGRAM writes its colors on `stream` (sys.stdout by default). The choice made for the standard output is exported for the programs started.
    A stream that is not the output of the process (a report kept in memory, a file) never gets colors, whatever the option."""
    stream = stream if stream is not None else sys.stdout
    try:
        terminal = bool(stream.isatty())
    except (AttributeError, ValueError):
        terminal = False
    try:
        fd = stream.fileno()
    except (AttributeError, OSError, ValueError):
        fd = None
    if fd not in (1, 2):
        # a terminal without a usual descriptor (pseudo-terminal of a test, copy of the output): the answers that remove the colors still count
        return terminal and _decide(program, argv, 1, True)[0]
    colors, choice = _decide(program, argv, fd, terminal)
    if fd == 2:
        same_output = _identity(1) == _identity(2)
        return _decide(program, argv, 1, terminal)[0] if same_output else colors
    os.environ[ENV_VARIABLE] = f"{_identity(1)}:{choice}"
    return colors


def for_child(program, argv, output_fd):
    """Value of NGINX_TOOLS_COLOR_OUT for the program PROGRAM whose output `output_fd` is only copied to ours (apps/_traduire.py, --anonymize)."""
    colors, choice = _decide(program, argv, 1, _tty(1), bash=True)
    if choice == "auto" and not _tty(1):
        choice = "always" if colors else "never"
    return f"{_identity(output_fd)}:{choice}"
