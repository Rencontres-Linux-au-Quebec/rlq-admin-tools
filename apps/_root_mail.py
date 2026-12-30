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
#
# apps/_root_mail.py - the messages that the system leaves in the mailbox of root (cron, chkrootkit, apt...), for the daily summary of system-hardening.sh.
#   show MAILBOX STATE          first line: number of new messages and the end of the mailbox; then their date, sender, subject and first lines
#   mark MAILBOX STATE END      these messages were sent: never shown again
# The mailbox is only read, never changed. Without STATE (first run): the messages of the last 24 hours. Exit code 0, 1 when the mailbox is unreadable.
import email
import email.policy
import email.utils
import json
import os
import re
import sys
import time

__version__ = "1.0.20261230.110826"

MESSAGES_MAX, LINES_MAX, READ_MAX = 30, 15, 8 * 1024 * 1024
START_RE = re.compile(rb"(?:\A|\n\n)(?=From \S+ +\w{3} \w{3} [ \d]\d \d)")


def start(mailbox, state):
    """(position of the first message not sent yet, True when nothing was ever sent). A mailbox emptied or replaced since: from its beginning."""
    here = os.stat(mailbox)
    try:
        with open(state, encoding="utf-8") as f:
            old = json.load(f)
        if old["inode"] == here.st_ino and 0 <= old["end"] <= here.st_size:
            return old["end"], False
        return 0, False
    except (OSError, ValueError, KeyError, TypeError):
        return 0, True


def messages(data):
    return [m for m in START_RE.split(data) if m.startswith(b"From ")]


def sent_at(message):
    try:
        return email.utils.parsedate_to_datetime(str(message["Date"])).timestamp()
    except (TypeError, ValueError, IndexError, OverflowError):
        return 0


def clean(text, size=200):
    return re.sub(r"[\x00-\x08\x0b-\x1f\x7f]", " ", str(text or ""))[:size].strip()


def digest(raw):
    message = email.message_from_bytes(raw.split(b"\n", 1)[-1], policy=email.policy.default)
    try:
        part = message.get_body(preferencelist=("plain", "html"))
        text = part.get_content() if part else ""
    except (LookupError, ValueError, AttributeError):
        text = ""
    lines = [clean(l) for l in str(text).splitlines() if l.strip()]
    more = [f"    ... (+{len(lines) - LINES_MAX})"] if len(lines) > LINES_MAX else []
    return sent_at(message), "\n".join([f"{clean(message['Date'], 40)} | {clean(message['From'], 80)} | {clean(message['Subject'])}"] + ["    " + l for l in lines[:LINES_MAX]] + more)


def show(mailbox, state):
    begin, first = start(mailbox, state)
    with open(mailbox, "rb") as f:
        end = f.seek(0, os.SEEK_END)
        skipped = end - begin > READ_MAX
        f.seek(end - READ_MAX if skipped else begin)
        data = f.read(end - f.tell())
    found = [digest(m) for m in messages(data)]
    if first:
        found = [x for x in found if x[0] > time.time() - 86400]
    print(len(found), end)
    if len(found) > MESSAGES_MAX or skipped:
        print(f"... {mailbox}")
    print("\n\n".join(x[1] for x in found[-MESSAGES_MAX:]))


def mark(mailbox, state, end):
    os.makedirs(os.path.dirname(state), mode=0o750, exist_ok=True)
    with open(state + ".new", "w", encoding="utf-8") as f:
        json.dump({"inode": os.stat(mailbox).st_ino, "end": int(end)}, f)
    os.replace(state + ".new", state)


if __name__ == "__main__":
    try:
        {"show": show, "mark": mark}[sys.argv[1]](*sys.argv[2:])
    except (OSError, ValueError) as problem:
        print(f"WARNING: apps/_root_mail.py: {problem}", file=sys.stderr)
        sys.exit(1)
