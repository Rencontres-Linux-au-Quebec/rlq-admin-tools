#!/usr/bin/env python3
# ========================================================================================================================
# Copyright (C) 2026 Services-Conseils Linux Inc.
# Copyright (C) 2026 Rencontres Linux au Quebec contributors
#
# This program is free software: you can redistribute it and/or modify it under the terms of the GNU Affero General Public
# License as published by the Free Software Foundation, either version 3 of the License, or (at your option) any later version.
# Full text: https://www.gnu.org/licenses/agpl-3.0.html
# ========================================================================================================================
# _verbose.py - common option -v/--verbose of the Python programs (shared module, apps/, loaded by importlib).
"""-v/--verbose: every external command (subprocess) and every web request (urllib) is shown on the error output, prefixed with "+ ",
also those of the shared modules of apps/. Usage, after parse_args():

    if args.verbose:
        load_module("_verbose").enable()
"""
import shlex
import subprocess
import sys
import urllib.request

__version__ = "1.0.20261207.081148"

HELP = {"en": "Show each external command run and each web request (on the error output)",
        "fr": "Affiche chaque commande externe lancée et chaque requête web (sur la sortie d'erreur)"}
_enabled = False


def _text(command):
    if isinstance(command, (list, tuple)):
        return shlex.join(str(part) for part in command)
    return str(command)


def enable(stream=None):
    """Shows the commands and the requests from now on (calling it twice changes nothing)."""
    global _enabled
    if _enabled:
        return
    _enabled = True
    popen_init = subprocess.Popen.__init__
    opener_open = urllib.request.OpenerDirector.open

    def traced_init(self, args, *rest, **kwargs):
        print("+ " + _text(args), file=stream or sys.stderr, flush=True)
        return popen_init(self, args, *rest, **kwargs)

    def traced_open(self, fullurl, *rest, **kwargs):
        url = fullurl.full_url if hasattr(fullurl, "full_url") else str(fullurl)
        method = fullurl.get_method() if hasattr(fullurl, "get_method") else "GET"
        print(f"+ {method} {url}", file=stream or sys.stderr, flush=True)
        return opener_open(self, fullurl, *rest, **kwargs)

    subprocess.Popen.__init__ = traced_init
    urllib.request.OpenerDirector.open = traced_open
