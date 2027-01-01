#!/usr/bin/env python3
# ========================================================================================================================
# Copyright (C) 2026 Services-Conseils Linux Inc.
# Copyright (C) 2026 Rencontres Linux au Quebec contributors
#
# This program is free software: you can redistribute it and/or modify it under the terms of the GNU Affero General Public
# License as published by the Free Software Foundation, either version 3 of the License, or (at your option) any later version.
# Full text: https://www.gnu.org/licenses/agpl-3.0.html
# ========================================================================================================================
# make-completions.py - generates the bash and zsh completion files of the programs of the repository.
#
# Output: completions/bash/PROGRAM (for /etc/bash_completion.d/) and completions/zsh/_PROGRAM (for the zsh site-functions folder).
# The options come from each program's --help (the same text the administrator reads): no program is run with a configuration
# file (NGINX_TOOLS_ETC_DEFAULT points to a folder that does not exist) and no program changes anything.
#
# Usage: python3 completions/make-completions.py [--check] [--version] [--help]
#   --check    : regenerates in memory and reports the files that differ from the ones in completions/ (exit 1 if any)
#   (the copy to the system folders is done by: rlq.sh --install-completions)
"""Genere les fichiers de complétion bash et zsh des programmes du dépôt, à partir de leur aide (--help)."""

__version__ = "1.5.20270101.103756"

import argparse
import os
import re
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
BASH_DIR = os.path.join(HERE, "bash")
ZSH_DIR = os.path.join(HERE, "zsh")
BASH_TARGET = "/etc/bash_completion.d"
ZSH_TARGET = "/usr/local/share/zsh/site-functions"
ENV_KEEP = ("PATH", "HOME")
FILE_METAVARS = ("FILE", "FICHIER", "PATH", "CHEMIN", "FILES")

# "  -c, --config FILE      description", "  --anonymize    description", "  --lang, --language LANG"
OPTION_RE = re.compile(r"^\s{1,8}(?:(-[A-Za-z])(?: [A-Z][A-Z0-9_]*,)?,?\s+)?(--[A-Za-z][\w-]*(?:, --[A-Za-z][\w-]*)*)(?=[\s=\[]|$)(.*)$")
# 1.5: "--lang LANG, --language LANG", written by argparse until Python 3.12; "--lang, --language LANG" since 3.13
TWO_NAMES_RE = re.compile(r"^(\s{1,8}--[A-Za-z][\w-]*) (\S+), (--[A-Za-z][\w-]*) \2(?=\s|$)")
# 1.4: the values after the option: "FILE", "=FILE", "[DAYS]", "GROUP USER", "IP [IP...]", "NAME[,NAME...]", '"HH:MM ..."'. One space is enough before the description.
VALUE_RE = re.compile(r'^(?:=|\s)?("[^"]*"|\[?[A-Z<][A-Z0-9_.,/<>:\[\]|-]*\]?)(?=\s|$)')


def programs():
    """Every program of the repository: the .py and .sh files at its root (the tests and the folders are not programs)."""
    names = sorted(n for n in os.listdir(REPO) if n.endswith((".py", ".sh")) and os.path.isfile(os.path.join(REPO, n)))
    return names


def run_help(name):
    """The text of `PROGRAM --help`, read on the standard output (the usage errors go to the error output)."""
    command = ["python3", name] if name.endswith(".py") else ["bash", name]
    # COLUMNS: no line is cut, so that the text does not depend on the version of argparse.
    # Whitelisted environment: the variables of the programs (NGINX_TOOLS_*, NGINX_ODOO_DIR...) change their help text.
    env = {k: os.environ[k] for k in ENV_KEEP if k in os.environ}
    env.update(COLUMNS="2000", NGINX_TOOLS_ETC_DEFAULT="/nonexistent-completions", LANGUAGE="en", LANG="C.UTF-8", LC_ALL="C.UTF-8", TZ="UTC")
    try:
        done = subprocess.run(command + ["--help"], cwd=REPO, env=env, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=60)
    except (OSError, subprocess.TimeoutExpired) as problem:
        raise SystemExit(f"make-completions.py: {name} --help : {problem}")
    return done.stdout


def parse_options(text):
    """{long name: {"short": "-c" or "", "arg": metavar or "", "desc": text}} from the lines of the options of --help.
    A description goes on the following lines when they are indented more than the option (the help wraps them)."""
    found = {}
    last = None
    for line in text.splitlines():
        line = TWO_NAMES_RE.sub(r"\1, \3 \2", line)
        match = OPTION_RE.match(line)
        if not match:
            if last is not None and line.startswith(" " * 12) and line.strip():
                last["desc"] = propre((last["desc"] + " " + line.strip()).strip())
            else:
                last = None
            continue
        short, names, rest = match.groups()
        metavar = ""
        while rest and not rest.startswith("  "):            # two spaces: the description begins
            value = VALUE_RE.match(rest)
            if not value:
                break
            metavar = (metavar + " " + value.group(1)).strip()
            rest = rest[value.end():]
        description = propre(rest.strip())
        names = names.split(", ")
        entry = found.setdefault(names[0], {"short": "", "arg": "", "desc": ""})
        for other in names[1:]:                                # "--lang, --language LANG": two names of one option
            found.setdefault(other, entry)
        if short:
            entry["short"] = short
        if metavar:
            entry["arg"] = re.sub(r'[\[\]<>"]', "", metavar)
        if description and not entry["desc"]:
            entry["desc"] = description
        last = entry
    # 1.4: --help too: the generator has just run it, so every program has it
    entry = found.setdefault("--help", {"short": "", "arg": "", "desc": "show the help"})
    if re.search(r"(?<![\w-])-h\b", text):
        entry["short"] = "-h"
    return found


# Characters forbidden in the texts of the repository (CLAUDE.md section 1): the help texts are cleaned before use.
PROPRE = str.maketrans({"\u2014": "-", "\u2013": "-", "\u2026": "...", "\u2018": "'", "\u2019": "'", "\u201c": '"', "\u201d": '"', "\u2192": "->"})


def propre(text):
    """The text with the typographic characters replaced by their ASCII form (the guillemets are kept)."""
    return text.translate(PROPRE)


def safe_name(name):
    """A bash function name from a program name: letters, digits and underscores only."""
    return "_rlq_" + re.sub(r"[^A-Za-z0-9]", "_", name)


def bash_text(name, options):
    """The bash completion file of one program."""
    takes_file = sorted(long for long, o in options.items() if o["arg"] and (o["arg"].upper() in FILE_METAVARS or "FILE" in o["arg"].upper()))
    takes_value = sorted(long for long, o in options.items() if o["arg"] and long not in takes_file)
    flags = sorted({o["short"] for o in options.values() if o["short"]} | set(options))
    stem = name[:-3]
    names = [name, stem]
    lines = [
        f"# bash completion of {name} (generated by completions/make-completions.py: do not edit, run the generator again)",
        f"{safe_name(name)}() {{",
        '    local cur prev',
        '    cur="${COMP_WORDS[COMP_CWORD]}"',
        '    prev="${COMP_WORDS[COMP_CWORD-1]}"',
        '    case "$prev" in',
    ]
    if takes_file:
        lines.append(f"        {'|'.join(takes_file)})")
        lines.append('            COMPREPLY=( $(compgen -f -- "$cur") )')
        lines.append("            return 0 ;;")
    if takes_value:
        lines.append(f"        {'|'.join(takes_value)})")
        lines.append("            return 0 ;;")
    lines += [
        "    esac",
        '    if [[ "$cur" == -* ]]; then',
        f'        COMPREPLY=( $(compgen -W "{" ".join(flags)}" -- "$cur") )',
        "    else",
        '        COMPREPLY=( $(compgen -f -- "$cur") )',
        "    fi",
        "    return 0",
        "}",
        f"complete -F {safe_name(name)} {' '.join(names)}",
        "",
    ]
    return "\n".join(lines)


def zsh_clean(text):
    """A description that can sit between [ ] in a zsh _arguments specification."""
    return propre(text).replace("'", "").replace("[", "(").replace("]", ")").replace(":", " -")[:200]


def zsh_text(name, options):
    """The zsh completion file of one program (function _NAME, with #compdef for the two names)."""
    stem = name[:-3]
    lines = [
        f"#compdef {name} {stem}",
        f"# zsh completion of {name} (generated by completions/make-completions.py: do not edit, run the generator again)",
        "_arguments -s \\",
    ]
    specs = []
    for long_name in sorted(options):
        o = options[long_name]
        desc = zsh_clean(o["desc"] or long_name)
        if o["arg"]:
            action = ":file:_files" if (o["arg"].upper() in FILE_METAVARS or "FILE" in o["arg"].upper()) else f":{zsh_clean(o['arg'])}:"
        else:
            action = ""
        if o["short"]:
            specs.append(f"'({o['short']} {long_name})'{{{o['short']},{long_name}}}'[{desc}]{action}'")
        else:
            specs.append(f"'{long_name}[{desc}]{action}'")
    for i, spec in enumerate(specs):
        lines.append("  " + spec + (" \\" if i < len(specs) - 1 else ""))
    if not specs:
        lines[-1] = "_arguments -s '*:file:_files'"
    lines.append("")
    return "\n".join(lines)


def generate():
    """{relative path: text} of every completion file of the repository."""
    files = {}
    for name in programs():
        # A program without options (rlq-role-run.sh: actions only) still gets its two files: the program name is completed.
        options = parse_options(run_help(name))
        files[os.path.join("bash", name)] = bash_text(name, options)
        files[os.path.join("zsh", "_" + name)] = zsh_text(name, options)
    return files


def write(files):
    for rel, text in files.items():
        path = os.path.join(HERE, rel)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as f:
            f.write(text)


def check(files):
    """The files that differ from the committed ones (or are missing), as relative paths."""
    differ = []
    for rel, text in files.items():
        path = os.path.join(HERE, rel)
        try:
            with open(path, encoding="utf-8") as f:
                if f.read() == text:
                    continue
        except OSError:
            pass
        differ.append(rel)
    return differ


def main(argv=None):
    parser = argparse.ArgumentParser(description="Bash and zsh completion files of the programs of the repository.")
    parser.add_argument("--check", action="store_true", help="Report the completion files that differ from the programs' --help (exit 1)")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    args = parser.parse_args(argv)
    files = generate()
    if args.check:
        differ = check(files)
        for rel in differ:
            print(f"[DIFF] completions/{rel}")
        print(f"[OK] {len(files)} files up to date" if not differ else f"[FAIL] {len(differ)} files to generate again")
        return 1 if differ else 0
    write(files)
    print(f"{len(files)} files written in completions/bash and completions/zsh")
    return 0


if __name__ == "__main__":
    sys.exit(main())
