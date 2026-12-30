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
# db-anonymize.py - ANONYMIZED COPY of an Odoo database, ready to import on a development server.
#   * Source: a database of this server (--db, read with pg_dump) or an existing archive (--input: .zip, .tar.xz, .sql, .dump). The source is never modified.
#   * Result: a .zip in the format of Odoo (dump.sql, manifest.json, filestore/), accepted by the database page of Odoo and by odoo-backup.sh --restore.
#   * Names, e-mail addresses and phone numbers of all the contacts are replaced everywhere: contacts, users, registrations, messages, tracking values...
#     The same address gives the same false address in every table. No table of correspondence is written.
#   * Passwords, API keys, sessions and mail server secrets are removed; photos and uploaded documents become neutral files.
#   * Before the archive is announced: it is read again to look for real values, then really imported into a temporary database (deleted afterwards), as an
#     ordinary PostgreSQL account, stopping at the first error, and the rows of every table are counted.
# Configuration (common rule): /etc/default/db-anonymize.conf THEN ~/.db-anonymize.conf (the last one wins), then the command line; -c/--config: that file ALONE. Keys: ANONYMIZE,
# CLEAR_MESSAGES, COLOR, COLUMNS, DB, DEST, EMAIL_DOMAIN, FILESTORE, FILESTORE_DIR, KEEP_ADDRESSES, KEEP_USERS, LANGUAGE, NO_IMPORT_TEST, PG_USER, THEME, VERBOSE.
# How: the text dump is read twice. Pass 1 learns the contacts, the columns and the unique constraints; pass 2 rewrites the COPY rows.
#
import argparse
import datetime
import glob
import hashlib
import html
import importlib.util
import io
import json
import os
import pwd
import re
import shutil
import signal
import subprocess
import sys
import tarfile
import tempfile
import time
import uuid
import zipfile
import zlib

__version__ = "1.1.20261230.132811"

SCRIPT_DIR = os.path.dirname(os.path.realpath(__file__))
SCRIPT_NAME = os.path.splitext(os.path.basename(__file__))[0]
CHANGELOG_FILE = os.path.join(SCRIPT_DIR, "CHANGELOG.md")
DEST_DEFAULT = "/var/lib/db-anonymize"
DOMAIN_DEFAULT = "example.com"               # reserved by RFC 2606: no message can reach anybody


def _start():
    """Common context (apps/_i18n.py: language, configuration, translator, parser); module missing (script copied alone): English, no configuration."""
    try:
        spec = importlib.util.spec_from_file_location("_i18n", os.path.join(SCRIPT_DIR, "apps", "_i18n.py"))
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module.demarrer(SCRIPT_DIR, SCRIPT_NAME, "DB_ANONYMIZE_LANG")
    except Exception:
        return None


I18N = _start()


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
        return COLOR_MODULE.enabled("db-anonymize", stream)
    return stream.isatty() and not os.environ.get("NO_COLOR") and os.environ.get("TERM") != "dumb"


colors_wanted()              # the choice is given to the programs started (NGINX_TOOLS_COLOR_OUT)
SCHEMA_CONFIG = {"CLEAR_MESSAGES": ("clear_messages", bool), "COLUMNS": ("columns", str), "DB": ("db", str), "DEST": ("dest", str), "EMAIL_DOMAIN": ("email_domain", str),
                 "FILESTORE": ("filestore", str), "FILESTORE_DIR": ("filestore_dir", str), "KEEP_ADDRESSES": ("keep_addresses", bool), "KEEP_USERS": ("keep_users", str),
                 "NO_IMPORT_TEST": ("no_import_test", bool), "PG_USER": ("pg_user", str)}


def fmt(template, **values):
    """Translate the TEMPLATE, then fill it: the names of tables and files are never translated."""
    text = I18N.tr(template) if I18N else template
    return text.format(**values) if values else text


def say(template, **values):
    print(fmt(template, **values), flush=True)


def color(code, text):
    return f"\x1b[{code}m{text}\x1b[0m" if colors_wanted() else text


def ok(template, **values):
    print(f"  {color('32', '[OK]')}   {fmt(template, **values)}", flush=True)


def attn(template, **values):
    print(f"  {color('33', '[ATTN]')} {fmt(template, **values)}", flush=True)


def skip(template, **values):
    print(f"  {color('33', '[SKIP]')} {fmt(template, **values)}", flush=True)


def fail(template, **values):
    print(f"  {color('31', '[FAIL]')} {fmt(template, **values)}", flush=True)


class AnonymizeError(Exception):
    """Error shown as is (message already translated), without traceback."""


def load_module(name):
    path = os.path.join(SCRIPT_DIR, "apps", name + ".py")
    if not os.path.isfile(path):
        return None
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def size(n):
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024 or unit == "GB":
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024
    return str(n)


# ------------------------------------------------------------------------------------------------------------------ rules
# Technical tables of Odoo: code, menus, modules, countries. Nothing personal; a change there could break an import or an update of module.
UNTOUCHED = re.compile(r"^(ir_model.*|ir_module.*|ir_ui_menu.*|ir_act(?!_server$).*|ir_asset|ir_exports.*|ir_sequence.*|ir_rule|res_lang|res_country.*|res_currency.*|res_groups.*|base_registry_signaling)$")
UNTOUCHED_COLUMNS = {"message_id", "references", "store_fname", "checksum", "mimetype", "tz", "lang"}      # message_id: threads of messages, not an address
EMAIL_COLUMN = re.compile(r"^(?:\w+_)?e?mail(?:_(?:from|to|cc|bcc|normalized|from_normalized|formatted|account))?$|^reply_to$|^email_\d$")
PHONE_OTHERS = {("sms_sms", "number"), ("phone_blacklist", "number"), ("phone_blacklist_remove", "phone")}
PHONE_COLUMN = re.compile(r"^(?:\w+_)?(?:phone|mobile|fax|telephone|cellphone|sms)(?:_(?:number|sanitized|normalized|\d))?$")
NAME_COLUMN = re.compile(r"^(?:\w+_)?(?:partner_name|partner_display_name|contact_name|first_?name|last_?name|nickname|livechat_username|legal_name|spouse_complete_name|sponsor_name|cardholder_name|acc_holder_name|author_name|visitor_name|"
                         r"customer_name|guest_name|company_name|emergency_contact)$|^common_name$")
NAME_TABLES = {"event_registration", "mailing_contact", "mail_guest", "hr_employee", "hr_candidate", "website_visitor"}      # their column « name » is a person
WHOLE_COLUMNS = {("mail_message", "record_name"), ("mail_tracking_value", "old_value_char"), ("mail_tracking_value", "new_value_char"), ("discuss_channel", "name"),
                 ("mail_channel", "name"), ("resource_resource", "name")}      # a value that is exactly the name of a contact, even in one word
STREET_COLUMN = re.compile(r"^(?:private_)?street(?:2|_name|_number|_number2)?$")
PARTNER_CLEAR = {"vat", "website", "signup_token", "signup_type", "signup_expiration", "partner_latitude", "partner_longitude"}
EMPLOYEE_CLEAR = {"ssnid", "sinid", "identification_id", "passport_id", "visa_no", "permit_no", "pin", "barcode"}
USER_CLEAR = {"password", "totp_secret", "oauth_access_token", "oauth_uid", "signature", "totp_last_counter"}
# Keys and passwords of the connectors (payment, SMS, calendars...): emptied. Token of a document (link of the portal), often unique and required: a new random one.
SECRET_COLUMN = re.compile(r"_(?:password|secret|api_key|secret_key|client_key|hmac_key|signature_key|transaction_key|merchant_key|webhook_key|verification_key|authorization_code|rtoken|token)$|^(?:password|credential)$")
NEW_TOKEN = {"access_token", "invite_token"}
# Rows removed (keys, sessions, IP addresses, queues): only when no other table refers to them.
EMPTIED = {"res_users_apikeys", "auth_totp_device", "bus_bus", "mail_push", "mail_push_device", "res_device_log", "ir_logging", "ir_profile", "res_users_apikeys_show"}
SECRET_PARAMETER = re.compile(r"(?:^|[._])(?:api_?key|client_secret|secret_key|private_key|access_token|auth_token)$", re.I)
PERSONAL_MODELS = ("res.partner", "res.users", "hr.", "mail.", "discuss.", "event.registration", "survey.user", "crm.", "calendar.", "sign.", "helpdesk.", "documents.", "account.",
                   "sale.", "project.", "note.")
ADMIN_EXTENSIONS = {"pg_stat_statements", "pg_buffercache", "pgstattuple", "pageinspect", "amcheck", "pg_repack", "pg_visibility", "pg_freespacemap", "pg_prewarm"}      # tools of the administrator, never used by Odoo
KINDS = ("clear", "email", "keep", "name", "phone", "text")
# Lines of a dump that fail (or need the superuser) on another server, and that Odoo does not need.
DROPPED_LINES = re.compile(r"^(?:GRANT .*;|REVOKE .*;|ALTER DEFAULT PRIVILEGES .*;|ALTER .* OWNER TO .*;|COMMENT ON EXTENSION .*;|SET transaction_timeout = .*;|CREATE SCHEMA public;|"
                           r"COMMENT ON SCHEMA public .*;|\\(?:un)?restrict .*)$")

FIRST = "Alex Andy Ari Camille Charlie Claude Dominique Eden Gaby Jackie Jocelyn Kim Lou Maxime Morgan Noa Pascale Robin Sacha Sandy".split()
LAST = "Acacia Aulne Bouleau Cormier Magnolia Merisier Noyer Orme Palmier Peuplier Pin Platane Pruche Sapin Saule Sorbier Thuya Tilleul Tremble".split()
AREAS = ("204", "226", "236", "249", "250", "289", "306", "343", "365", "403", "416", "418", "431", "437", "438", "450", "506", "514", "519", "548", "579", "581", "587", "604", "613", "639",
         "647", "705", "709", "778", "780", "807", "819", "825", "867", "873", "902", "905")

# Local part, separator (also in a link: %40, or &#64;), domain. The negative lookbehind keeps the search linear on long base64 texts.
EMAIL = re.compile(r"(?:(?<![\w.+%-])|(?<=%[0-9A-Fa-f]{2}))([\w.+-]+)(@|%40|&#64;)([^\W_][\w-]*(?:\.[\w-]+)*\.[^\W\d_]{2,})")
FILE_ENDINGS = {"png", "jpg", "jpeg", "gif", "svg", "webp", "css", "scss", "js", "mjs", "map", "ico", "woff", "woff2", "ttf", "html", "xml", "json", "pdf", "min"}      # logo@2x.png is not an address
HEADER = re.compile(r'(?:"([^"\n]*)"|([^<>",;\n]*?))(\s*<\s*)([^<>\s]+(?:@|%40)[^<>\s]+)(\s*>)')
PHONE_TEXT = re.compile(r"(?<![\w.,/=#@-])(?:\+\d[\d .()-]{6,18}\d|(?:1[ .-]?)?\(?\d{3}\)?[ .-]?\d{3}[ .-]?\d{4})(?![\w-]|[.,]\d)")
PHONE_SHAPE = re.compile(r"^(?:\+|(?:1[ .-])?(?:\(\d{3}\) ?|\d{3}[.-])\d{3}[ .-]\d{4}$)")
TOKEN = re.compile(r"\\[nrtbf]|\w+")
UNESCAPES = {"b": "\b", "f": "\f", "n": "\n", "r": "\r", "t": "\t", "v": "\v"}
ESCAPE_RE = re.compile(r"\\(.)", re.S)
ESCAPES = str.maketrans({"\\": "\\\\", "\b": "\\b", "\f": "\\f", "\n": "\\n", "\r": "\\r", "\t": "\\t", "\v": "\\v"})


def unescape(field):
    """Field of a COPY row -> value (None for NULL)."""
    if field == "\\N":
        return None
    return ESCAPE_RE.sub(lambda m: UNESCAPES.get(m.group(1), m.group(1)), field) if "\\" in field else field


def escape(value):
    return "\\N" if value is None else value.translate(ESCAPES)


def digits(value):
    """Digits that identify a phone number: 514 555-0100, +1 (514) 555-0100 and 15145550100 are the same."""
    d = re.sub(r"\D", "", value)
    if d.startswith("00"):
        d = d[2:]
    return d[1:] if len(d) == 11 and d.startswith("1") else d


def lower(text):
    """Lower case that never changes the length (positions stay valid)."""
    low = text.lower()
    return low if len(low) == len(text) else "".join(c.lower() if len(c.lower()) == 1 else c for c in text)


def squeeze(name):
    return " ".join(lower(name).split())


# ---------------------------------------------------------------------------------------------------------------- the dump
class Column:
    def __init__(self, name, sql_type):
        self.name, self.type = name, sql_type
        self.not_null = " NOT NULL" in sql_type
        self.json = sql_type.startswith("json")
        self.text = self.json or sql_type.startswith(("character", "text", "citext"))
        m = re.match(r"character(?: varying)?\((\d+)\)", sql_type)
        self.limit = int(m.group(1)) if m else 0
        self.long = self.json or sql_type.startswith("text")


COPY_LINE = re.compile(r'^COPY (?:(\w+|"[^"]+")\.)?([\w$]+|"[^"]+") \((.*)\) FROM stdin;$')


def read_dump(stream):
    """Events of a text dump: ("line", text), ("copy", schema, table, [columns], text), ("row", [fields]), ("end",)."""
    inside = False
    for line in stream:
        line = line.rstrip("\n")
        if inside:
            if line == "\\.":
                inside = False
                yield ("end",)
            else:
                yield ("row", line.split("\t"))
            continue
        m = COPY_LINE.match(line) if line.startswith("COPY ") else None
        if m:
            inside = True
            yield ("copy", (m.group(1) or "public").strip('"'), m.group(2).strip('"'), [c.strip().strip('"') for c in m.group(3).split(",")], line)
        else:
            yield ("line", line)
    if inside:
        raise AnonymizeError(fmt("the dump is cut in the middle of a table: incomplete archive"))


class Structure:
    """What the text around the rows says: types of the columns, unique constraints, tables referred to, extensions."""
    def __init__(self):
        self.columns, self.uniques, self.referenced, self.extensions = {}, {}, set(), []
        self._table = self._alter = None

    @staticmethod
    def _name(text):
        return text.replace('"', "").split(".")[-1]

    def line(self, line):
        if self._table is not None:
            if line.startswith(")"):
                self._table = None
                return
            m = re.match(r'^    ("[^"]+"|[\w$]+) (.+?),?$', line)
            if m and m.group(1) != "CONSTRAINT":
                self.columns[self._table][m.group(1).strip('"')] = Column(m.group(1).strip('"'), m.group(2))
            return
        m = re.match(r"^CREATE (?:UNLOGGED )?TABLE (\S+) \($", line)
        if m:
            self._table = self._name(m.group(1))
            self.columns[self._table] = {}
            return
        m = re.match(r"^ALTER TABLE (?:ONLY )?(\S+)", line)
        if m:
            self._alter = self._name(m.group(1))
        m = re.match(r"^    ADD CONSTRAINT .+ (?:UNIQUE|PRIMARY KEY) \(([^()]+)\)", line)
        if m and self._alter:
            self._unique(self._alter, m.group(1))
        m = re.match(r"^CREATE UNIQUE INDEX .+ ON (\S+) USING btree \(([^()]+)\);$", line)
        if m:
            self._unique(self._name(m.group(1)), m.group(2))
        m = re.search(r" FOREIGN KEY .+ REFERENCES (\S+?)\(", line)
        if m:
            self.referenced.add(self._name(m.group(1)))
        m = re.match(r'^CREATE EXTENSION IF NOT EXISTS ("[^"]+"|\w+)', line)
        if m:
            self.extensions.append(m.group(1).strip('"'))

    def _unique(self, table, columns):
        names = [c.strip().split(" ")[0].strip('"') for c in columns.split(",")]
        if names not in self.uniques.setdefault(table, []):
            self.uniques[table].append(names)


# --------------------------------------------------------------------------------------------------------- the replacements
class Faker:
    """False names, addresses and numbers. One real value always gives the same false value; two real values never give the same address or number."""
    def __init__(self, domain):
        self.domain = domain
        self.names, self.emails, self.phones, self.variants = {}, {}, {}, {}
        self.kept_names, self.kept_emails, self.kept_phones, self.made = set(), set(), set(), set()
        self.phrases, self.counter = {}, 0

    def next(self):
        self.counter += 1
        return self.counter

    @staticmethod
    def person(number, company=False):
        tree = LAST[(number // len(FIRST)) % len(LAST)]
        return f"Groupe {tree} {number}" if company else f"{FIRST[number % len(FIRST)]} {tree} {number}"

    def name(self, value, number=None, company=False):
        key = squeeze(value)
        if not key or key in self.kept_names:
            return value
        if key not in self.names:
            self.names[key] = self.person(number or self.next(), company)
        return self.names[key]

    def bind_email(self, address, number):
        """The address of the contact N becomes contactN@..."""
        key = address.lower()
        if key not in self.emails and key not in self.kept_emails:
            false = f"contact{number}@{self.domain}"
            if false in self.made:
                return
            self.emails[key] = false
            self.made.add(false)

    def email(self, address):
        key = address.lower()
        if key in self.kept_emails or key in self.made:
            return address
        if key not in self.emails:
            self.bind_email(address, self.next())
            while key not in self.emails:
                self.bind_email(address, self.next())
        false = self.emails[key]
        if address == key:
            return false
        # Jean@x.org and jean@x.org: two values of a unique column, one normalized address. The false ones differ by their capital letters too.
        seen = self.variants.setdefault(key, {})
        mask = seen.setdefault(address, min(len(seen) + 1, 127))
        return "".join(c.upper() if mask >> i & 1 else c for i, c in enumerate("contact")) + false[7:]

    def phone(self, value, compact=False):
        key = digits(value)
        if key in self.kept_phones:
            return value
        if key not in self.phones:
            n = len(self.phones)
            first = len(AREAS) * 100                         # 555-0100 to 555-0199 first: numbers reserved for fiction
            if n < first:
                area, last = AREAS[n % len(AREAS)], 100 + n // len(AREAS)
            else:
                area, last = AREAS[(n - first) % len(AREAS)], 2000 + (n - first) // len(AREAS)
            self.phones[key] = (area, f"{last:04d}")
        area, last = self.phones[key]
        return f"+1{area}555{last}" if compact or re.fullmatch(r"\+?\d+", value.strip()) else f"+1 {area}-555-{last}"

    # -------------------------------------------------------------------------------------------------- inside a text
    def add_phrase(self, real, false):
        variants = {real, html.escape(real), html.escape(real, quote=False)}
        variants |= {v.replace(" ", space) for v in variants for space in ("\xa0", "&nbsp;")}      # written by the editor of Odoo
        for low in variants:
            words = TOKEN.findall(low)
            if len(words) >= 2:
                self.phrases.setdefault((words[0], words[1]), {})[low[low.index(words[0]):]] = false

    def build_phrases(self):
        """Names of two words or more (one word, « Martin » or « Linux », would damage ordinary texts)."""
        for real, false in self.names.items():
            if len(real) >= 6 and len(re.findall(r"\w+", real)) >= 2:
                self.add_phrase(real, false)
        self.phrases = {k: sorted(v.items(), key=lambda p: -len(p[0])) for k, v in self.phrases.items()}

    def _email_match(self, m):
        local, sep, domain = m.groups()
        if domain.rsplit(".", 1)[1].lower() in FILE_ENDINGS or re.match(r"\d+x\.", domain):
            return m.group(0)
        prefix = ""                                          # JSON: in "\njean@x.org" the n belongs to the line break, not to the address
        if m.start() and m.string[m.start() - 1] == "\\" and local[0] in "nrtbfu":
            cut = 5 if local[0] == "u" and re.match(r"u[0-9a-fA-F]{4}", local) else 1
            prefix, local = local[:cut], local[cut:]
            if not local:
                return m.group(0)
        false = self.email(f"{local}@{domain}")
        return prefix + (false.replace("@", sep) if sep != "@" else false)

    def emails_in(self, text):
        return EMAIL.sub(self._email_match, text) if "@" in text or "%40" in text or "&#64;" in text else text

    def names_in(self, text):
        if not self.phrases:
            return text
        low, out, done = lower(text), [], 0
        words = list(TOKEN.finditer(low))
        texts = [w.group(0) for w in words]
        for i, found in enumerate(map(self.phrases.get, zip(texts, texts[1:]))):       # looked for by their first two words
            m = words[i]
            if not found or m.start() < done:
                continue
            for real, false in found:
                end = m.start() + len(real)
                if low.startswith(real, m.start()) and not (end < len(low) and (low[end].isalnum() or low[end] == "_") and (real[-1].isalnum())):
                    out.append(text[done:m.start()])
                    out.append(false)
                    done = end
                    break
        return "".join(out) + text[done:] if out else text

    def phones_in(self, text, shapes):
        def one(m):
            key = digits(m.group(0))
            if key in self.phones or (shapes and PHONE_SHAPE.match(m.group(0)) and len(key) >= 8):
                return self.phone(m.group(0))
            return m.group(0)
        return PHONE_TEXT.sub(one, text)

    def text(self, value, shapes=False):
        return self.phones_in(self.names_in(self.emails_in(value)), shapes)

    def header(self, value):
        """« "Jean Tremblay" <jean@x.org>, marie@x.org »: names and addresses."""
        if "{{" in value or "{%" in value or "${" in value:      # template of Odoo, not an address
            return self.emails_in(value)

        def one(m):
            shown = m.group(1) if m.group(1) is not None else m.group(2).strip()
            address = self.emails_in(m.group(4))
            shown = f'"{self.name(shown)}"' if shown and "@" not in shown else f'"{address}"' if shown else ""
            lead = "" if m.group(1) is not None else m.group(2)[:len(m.group(2)) - len(m.group(2).lstrip())]
            return lead + shown + (" <" if shown else "<") + address + ">"
        res = self.names_in(self.emails_in(HEADER.sub(one, value)))
        return res if EMAIL.search(res) else self.email(squeeze(value))      # not a valid address (jean@gmail,com): replaced whole


def placeholder_png():
    """Grey square of 128 x 128."""
    def chunk(kind, data):
        return len(data).to_bytes(4, "big") + kind + data + zlib.crc32(kind + data).to_bytes(4, "big")
    rows = (b"\0" + b"\xbb" * 128) * 128
    return b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", (128).to_bytes(4, "big") * 2 + b"\x08\0\0\0\0") + chunk(b"IDAT", zlib.compress(rows, 9)) + chunk(b"IEND", b"")


def placeholder_pdf():
    objects = [b"<< /Type /Catalog /Pages 2 0 R >>", b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>", b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >>"]
    out, offsets = b"%PDF-1.4\n", []
    for i, body in enumerate(objects, 1):
        offsets.append(len(out))
        out += b"%d 0 obj\n" % i + body + b"\nendobj\n"
    xref = len(out)
    return out + b"xref\n0 4\n0000000000 65535 f \n" + b"".join(b"%010d 00000 n \n" % o for o in offsets) + b"trailer\n<< /Size 4 /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n" % xref


PLACEHOLDERS = {"png": (placeholder_png(), "image/png"), "pdf": (placeholder_pdf(), "application/pdf"), "txt": (b"File removed by the anonymization.\n", "text/plain")}


class Anonymizer:
    def __init__(self, domain=DOMAIN_DEFAULT, keep_users=(), keep_addresses=False, clear_messages=False, filestore="safe", columns=None, progress=None):
        self.fake, self.structure = Faker(domain), Structure()
        self.keep_users, self.keep_addresses, self.clear_messages, self.filestore = {u.lower() for u in keep_users}, keep_addresses, clear_messages, filestore
        self.extra, self.progress = columns or {}, progress or (lambda table, rows: None)
        self.partners, self.users, self.companies, self.system, self.other_names, self.other_phones, self.raw_emails = {}, {}, set(), {}, {}, {}, set()
        self.modules, self.version, self.rows, self.written, self.emptied = {}, "", {}, {}, {}
        self.kept_partners, self.logins, self.partner_names, self.kept_logins, self.admin_login = set(), {}, {}, set(), ""
        self.other_schemas = set()
        self.kept_files, self.placeholders, self.replaced_files, self.changed, self.unknown_columns, self.last = set(), {}, 0, {}, [], ""

    # --------------------------------------------------------------------------------------------------- choice of a rule
    def kind(self, table, column):
        """What to do with a column: None, clear, name, whole, email, emails (addresses only), phone, text, token."""
        c = column.name
        if (table, c) in self.extra:
            kind = self.extra[(table, c)]
            return None if kind == "keep" else "text" if column.json and kind != "clear" else kind
        if table == "res_partner" and c in PARTNER_CLEAR or table == "res_users" and c in USER_CLEAR:
            return "clear"
        if table in ("ir_mail_server", "fetchmail_server") and c in ("smtp_user", "smtp_pass", "user", "password") or table == "hr_employee" and c in EMPLOYEE_CLEAR:
            return "clear"
        if UNTOUCHED.match(table) or not column.text or c in UNTOUCHED_COLUMNS:
            return None
        if c in NEW_TOKEN:
            return "token"
        if SECRET_COLUMN.search(c):
            return "clear"
        if STREET_COLUMN.match(c) and not column.json:
            return None if self.keep_addresses else "clear"
        if table.startswith("ir_") and table not in ("ir_attachment", "ir_ui_view", "ir_filters"):
            return "emails"
        if self.clear_messages and (table, c) in (("mail_message", "body"), ("mail_mail", "body_html"), ("mail_mail", "body_content")):
            return "clear"
        if (table, c) in WHOLE_COLUMNS:
            return "whole"
        if not column.json and "[]" not in column.type:
            if table != "mail_template" and EMAIL_COLUMN.match(c):
                return "email"
            if PHONE_COLUMN.match(c) or (table, c) in PHONE_OTHERS:
                return "phone"
            if NAME_COLUMN.match(c) or (c == "name" and table in NAME_TABLES):
                return "name"
        return "text"

    def plan(self, table, names):
        known = self.structure.columns.get(table, {})
        columns = [known.get(n) or Column(n, "unknown") for n in names]
        return columns, [(i, c, k) for i, c in enumerate(columns) for k in [self.kind(table, c)] if k]

    # ------------------------------------------------------------------------------------------------------------- pass 1
    def learn(self, stream):
        table, wanted, plan, count, complete = None, None, (), 0, False
        needed = {"res_partner": ("id", "name", "email", "phone", "mobile", "is_company", "parent_id", "commercial_company_name"),
                  "res_users": ("id", "login", "partner_id", "active", "share"), "res_company": ("partner_id", "name"), "ir_model_data": ("module", "name", "model", "res_id"),
                  "ir_module_module": ("name", "state", "latest_version")}
        for event in read_dump(stream):
            if event[0] == "line":
                self.structure.line(event[1])
                complete = complete or event[1].startswith("-- PostgreSQL database dump complete")
                if event[1].startswith("INSERT INTO "):
                    raise AnonymizeError(fmt("this dump was made with INSERT orders: make it again with pg_dump without --inserts"))
            elif event[0] == "copy":
                table, count = event[2], 0
                if event[1] != "public":
                    self.other_schemas.add(table)
                columns = event[3]
                wanted = [(n, columns.index(n)) for n in needed.get(table, ()) if n in columns]
                plan = [p for p in self.plan(table, columns)[1] if p[2] in ("name", "phone", "email")] if table != "res_partner" else []
                self.unknown_columns += [f"{t}.{c}" for t, c in self.extra if t == table and c not in columns]
                self.last = table
            elif event[0] == "row":
                count += 1
                fields = event[1]
                if count % 20000 == 0:
                    self.progress(table, count)
                if wanted:
                    self._learn_row(table, {n: unescape(fields[i]) for n, i in wanted})
                for i, _column, kind in plan:
                    if fields[i] in ("\\N", ""):
                        continue
                    value = unescape(fields[i])
                    if kind == "name":
                        self.other_names[value] = None
                    elif kind == "phone":
                        self.other_phones[value] = None
                    elif "{{" not in value:
                        for m in HEADER.finditer(value):
                            shown = m.group(1) if m.group(1) is not None else m.group(2).strip()
                            if shown and "@" not in shown:
                                self.other_names[shown] = None
                        if not EMAIL.search(value) and "@" in value:
                            self.raw_emails.add(value)
            else:
                self.rows[table] = self.rows.get(table, 0) + count
        if not {"res_partner", "res_users", "ir_module_module"} <= set(self.rows):
            raise AnonymizeError(fmt("this is not the dump of an Odoo database (tables res_partner, res_users and ir_module_module not found)"))
        if not complete:
            raise AnonymizeError(fmt("the end mark of pg_dump is missing: incomplete archive"))
        self._build()

    def _learn_row(self, table, r):
        if table == "res_partner":
            self.partners[int(r["id"])] = r
        elif table == "res_users":
            self.users[int(r["id"])] = r
        elif table == "res_company" and r.get("partner_id"):
            self.companies.add(int(r["partner_id"]))
        elif table == "ir_model_data" and r["module"] == "base" and r["model"] in ("res.users", "res.partner") and r["res_id"]:
            self.system[r["name"]] = (r["model"], int(r["res_id"]))
        elif table == "ir_module_module" and r["state"] == "installed":
            self.modules[r["name"]] = r["latest_version"] or ""
            if r["name"] == "base":
                self.version = r["latest_version"] or ""

    def _build(self):
        fake = self.fake
        fake.counter = max(self.partners, default=0)
        logins = {(u["login"] or "").lower() for u in self.users.values()}
        missing = sorted(self.keep_users - logins)
        if missing:
            raise AnonymizeError(fmt("--keep-users: no user has this login: {names}", names=", ".join(missing)))
        system_users = {res for name, (model, res) in self.system.items() if model == "res.users" and name != "user_admin"}
        admin = self.system.get("user_admin", ("", 2))[1]
        personal = {i for i, u in self.users.items() if (u["login"] or "").lower() in self.keep_users}
        technical = {res for _name, (model, res) in self.system.items() if model == "res.partner" and _name in ("partner_root", "public_partner")}
        for uid in system_users | personal:
            partner = self.users.get(uid, {}).get("partner_id")
            if partner:
                technical.add(int(partner))
        self.kept_partners = technical & set(self.partners)
        for pid in self.kept_partners:
            p = self.partners[pid]
            fake.kept_names.add(squeeze(p["name"] or ""))
            fake.kept_emails.update(f"{m.group(1)}@{m.group(3)}".lower() for m in EMAIL.finditer(p.get("email") or ""))
            fake.kept_phones.update(digits(p[c]) for c in ("phone", "mobile") if p.get(c))
        for uid in system_users | personal:
            if uid in self.users:
                self.kept_logins.add(uid)
                self.logins[uid] = self.users[uid]["login"]
                if uid in personal:
                    fake.kept_emails.add(self.users[uid]["login"].lower())
        for pid in self.companies & set(self.partners):            # the organization keeps its name; its address and number are replaced (they are often those of a person)
            fake.kept_names.add(squeeze(self.partners[pid]["name"] or ""))
        fake.kept_names.discard("")
        fake.kept_phones.discard("")
        for pid, p in sorted(self.partners.items(), key=lambda i: (i[0] in self.companies, i[0])):       # a person first: the organization may use the address of a person
            if pid in self.kept_partners or pid in self.companies:
                self.partner_names[pid] = p["name"]
            elif p["name"]:
                false = fake.person(pid, p.get("is_company") == "t")
                self.partner_names[pid] = p["name"] if squeeze(p["name"]) in fake.kept_names else false
                if squeeze(p["name"]) not in fake.kept_names:
                    fake.names.setdefault(squeeze(p["name"]), false)
            m = EMAIL.search(p.get("email") or "")
            if m:
                fake.bind_email(f"{m.group(1)}@{m.group(3)}", pid)
            elif p.get("email") and "@" in p["email"]:
                self.raw_emails.add(p["email"])
            for c in ("phone", "mobile"):
                if p.get(c) and re.search(r"\d", p[c]) and digits(p[c]) not in fake.kept_phones:
                    fake.phone(p[c])
        taken = {v.lower() for v in self.logins.values() if v}
        for uid, u in sorted(self.users.items()):
            if uid in self.logins:
                continue
            pid = int(u["partner_id"]) if u["partner_id"] else 0
            if EMAIL.fullmatch(u["login"] or "") and pid:
                fake.bind_email(u["login"], pid)
            login = "admin" if uid == admin else fake.emails.get((u["login"] or "").lower()) or f"user{uid}"
            limit = getattr(self.structure.columns.get("res_users", {}).get("login"), "limit", 0)
            if login.lower() in taken or limit and len(login) > limit:
                login = f"user{uid}" if uid != admin else f"admin{uid}"
            taken.add(login.lower())
            self.logins[uid] = login
            if uid == admin:
                self.kept_logins.add(uid)
                if u.get("active") != "f":
                    self.admin_login = login
        for value in self.other_names:
            fake.name(value)
        for value in self.other_phones:
            if re.search(r"\d", value) and digits(value) not in fake.kept_phones:
                fake.phone(value)
        for raw in sorted(self.raw_emails):
            fake.add_phrase(squeeze(raw), fake.email(squeeze(raw)))
        fake.build_phrases()

    # ------------------------------------------------------------------------------------------------------------- pass 2
    def rewrite(self, stream, write):
        """Write the anonymized dump: write(text) receives whole lines."""
        table = names = special = None
        columns, plan, uniques, count, kept = [], [], [], 0, 0
        emptied = False
        for event in read_dump(stream):
            if event[0] == "row":
                count += 1
                if count % 20000 == 0:
                    self.progress(table, count)
                if emptied:
                    continue
                fields = event[1]
                before = fields[:] if uniques else None
                row_plan = plan
                if special:
                    row_plan = special(names, fields, plan)
                    if row_plan is None:
                        continue
                for i, column, kind in row_plan:
                    field = fields[i]
                    if field == "\\N" or (field == "" and kind != "clear"):
                        continue
                    if kind == "clear":
                        fields[i] = "\\N" if not column.not_null else "{}" if column.json else "" if column.text else "f" if column.type.startswith("bool") else "0"
                        continue
                    value = unescape(field)
                    new = self.value(value, column, kind)
                    if new != value:
                        if column.limit:
                            new = new[:column.limit]
                        fields[i] = escape(new)
                        self.changed[table] = self.changed.get(table, 0) + 1
                for positions, seen in uniques:
                    self._distinct(fields, before, positions, seen, columns)
                kept += 1
                write("\t".join(fields) + "\n")
            elif event[0] == "copy":
                table, names, count, kept = event[2], {n: i for i, n in enumerate(event[3])}, 0, 0
                columns, plan = self.plan(table, event[3])
                special = {"res_partner": self._partner, "res_users": self._user, "ir_attachment": self._attachment, "ir_config_parameter": self._parameter, "ir_ui_view": self._view,
                           "ir_mail_server": self._server, "fetchmail_server": self._server, "res_partner_bank": self._bank}.get(table)
                touched = {i for i, _c, _k in plan} | ({names["login"]} if table == "res_users" else set())
                uniques = [([names[c] for c in u], {}) for u in self.structure.uniques.get(table, []) if all(c in names for c in u) and touched & {names[c] for c in u}]
                emptied = table in EMPTIED and table not in self.structure.referenced
                write(event[4] + "\n")
            elif event[0] == "end":
                self.written[table] = self.written.get(table, 0) + kept
                if emptied and count:
                    self.emptied[table] = count
                write("\\.\n")
            elif not self.dropped(event[1]):
                write(event[1] + "\n")

    @staticmethod
    def dropped(line):
        if DROPPED_LINES.match(line):
            return True
        m = re.match(r'^CREATE EXTENSION IF NOT EXISTS ("[^"]+"|\w+)', line)
        return bool(m) and m.group(1).strip('"') in ADMIN_EXTENSIONS

    def value(self, value, column, kind):
        fake = self.fake
        if kind == "token":
            return str(uuid.uuid4())
        if kind == "email":
            return fake.header(value)
        if kind == "emails":
            return fake.emails_in(value)
        if kind == "phone":
            return fake.phone(value, column.name.endswith(("sanitized", "normalized"))) if re.search(r"\d", value) else fake.text(value)
        if kind == "name":
            return fake.name(value)
        if kind == "whole":
            parts = value.split(", ")
            known = [fake.names.get(squeeze(p)) for p in parts]
            if any(known):
                value = ", ".join(k or p for k, p in zip(known, parts))
            return fake.text(value, True)
        return fake.text(value, column.long)

    @staticmethod
    def _distinct(fields, before, positions, seen, columns):
        """Two rows of a unique constraint must stay different: a number is added to the second one."""
        key = tuple(fields[p] for p in positions)
        if "\\N" in key:
            return
        if key in seen and any(fields[p] != before[p] for p in positions):
            p = next(p for p in positions if fields[p] != before[p])
            base, n = fields[p], 2
            while key in seen:
                head, at, tail = base.partition("@")
                text = f"{head}-{n}{at}{tail}"
                if columns[p].limit:
                    text = f"{head[:max(1, columns[p].limit - len(str(n)) - 1 - len(at + tail))]}-{n}{at}{tail}"
                fields[p] = text
                key, n = tuple(fields[q] for q in positions), n + 1
        seen[key] = True

    # ---------------------------------------------------------------------------------------------------- special tables
    def _partner(self, names, fields, plan):
        pid = int(fields[names["id"]])
        own = {"name", "complete_name", "display_name", "commercial_company_name"}
        real = self.partners[pid]["name"]
        false = self.partner_names.get(pid)
        if "name" in names and real:
            fields[names["name"]] = escape(false)
        for c in ("complete_name", "display_name"):
            if c in names and fields[names[c]] not in ("\\N", ""):
                fields[names[c]] = escape(self._complete(pid, unescape(fields[names[c]])))
        if "commercial_company_name" in names and fields[names["commercial_company_name"]] not in ("\\N", ""):
            value = unescape(fields[names["commercial_company_name"]])
            fields[names["commercial_company_name"]] = escape(false if real and squeeze(value) == squeeze(real) else self.fake.name(value))
        self.changed["res_partner"] = self.changed.get("res_partner", 0) + 1
        if pid in self.kept_partners:                             # its own data stay; the name of its company or of another contact in its notes does not
            return [p for p in plan if p[1].name not in own and p[2] == "text"]
        if pid in self.companies:
            return [p for p in plan if p[1].name not in own and p[2] != "clear"]
        return [p for p in plan if p[1].name not in own]

    def _complete(self, pid, value):
        """« Parent, Child », « Company, Invoice address »: rebuilt from the false names."""
        p = self.partners[pid]
        parent = int(p["parent_id"]) if p.get("parent_id") else 0
        own = self.partner_names.get(pid)
        if p["name"] and squeeze(value) == squeeze(p["name"]):
            return own
        if parent in self.partners and self.partners[parent]["name"]:
            above = self.partner_names.get(parent) or ""
            if own:
                return f"{above}, {own}"
            real = self.partners[parent]["name"]
            return above + value[len(real):] if value.startswith(real) else above
        if own and p.get("commercial_company_name"):
            return f"{self.fake.name(p['commercial_company_name'])}, {own}"
        return own or self.fake.name(value)

    def _user(self, names, fields, plan):
        uid = int(fields[names["id"]])
        fields[names["login"]] = escape(self.logins[uid])
        kept = {"password", "totp_secret", "totp_last_counter"} if uid in self.kept_logins else set()
        if uid in self.kept_logins and (self.users[uid]["login"] or "").lower() in self.keep_users:
            return []
        return [p for p in plan if p[1].name != "login" and p[1].name not in kept]

    def _server(self, names, fields, plan):
        if "active" in names:
            fields[names["active"]] = "f"
        return plan

    def _bank(self, names, fields, plan):
        number = f"XX{int(fields[names['id']]):010d}"
        for c in ("acc_number", "sanitized_acc_number"):
            if c in names and fields[names[c]] != "\\N":
                fields[names[c]] = number
        return [p for p in plan if p[1].name not in ("acc_number", "sanitized_acc_number")]

    def _parameter(self, names, fields, plan):
        key = fields[names["key"]]
        if key.startswith("mail.web_push_vapid_"):               # Odoo creates new ones
            return None
        if key == "database.secret":
            fields[names["value"]] = str(uuid.uuid4())
        elif SECRET_PARAMETER.search(key) and fields[names["value"]] != "\\N":
            fields[names["value"]] = "anonymized"
        return [p for p in plan if p[1].name != "key"]

    @staticmethod
    def _view(names, fields, plan):
        """The pages written on the website only (copy of a view for one website, or page created there): the views of the modules are code."""
        website = "website_id" in names and fields[names["website_id"]] != "\\N"
        return [p for p in plan if p[1].name in ("arch_db", "arch_prev", "name", "visibility_password")] if website else []

    def _attachment(self, names, fields, plan):
        def get(c):
            return unescape(fields[names[c]]) if c in names else None
        stored, inside = get("store_fname"), "db_datas" in names and fields[names["db_datas"]] != "\\N"
        plan = [p for p in plan if p[1].name in ("name", "url", "description", "index_content", "res_name", "access_token")]
        if get("type") != "binary" or not (stored or inside):
            return plan
        organization = get("res_model") == "res.partner" and (get("res_id") or "").isdigit() and int(get("res_id")) in self.companies | self.kept_partners       # its logo
        if self.filestore == "all" or organization or self._harmless(get("res_model") or "", get("res_field"), get("public") == "t", get("url") or ""):
            if stored:
                self.kept_files.add(stored)
            return plan
        mimetype = get("mimetype") or ""
        content, mimetype = PLACEHOLDERS["png" if mimetype.startswith("image/") else "pdf" if mimetype == "application/pdf" else "txt"]
        sha = hashlib.sha1(content).hexdigest()
        self.placeholders[f"{sha[:2]}/{sha}"] = content
        self.replaced_files += 1
        for c, v in (("store_fname", f"{sha[:2]}/{sha}"), ("checksum", sha), ("file_size", str(len(content))), ("mimetype", mimetype), ("db_datas", None), ("index_content", None)):
            if c in names:
                fields[names[c]] = escape(v)
        return plan

    @staticmethod
    def _harmless(model, field, public, url):
        """Images of the website, of the events, of the products, style sheets: kept. Photos of people, documents joined to messages or records: replaced."""
        if model.startswith(PERSONAL_MODELS):
            return False
        return public or bool(field) or url.startswith("/web/assets/") or model in ("ir.ui.view", "ir.ui.menu", "ir.module.module")

    # ------------------------------------------------------------------------------------------------------------ control
    def residues(self, stream):
        """{table.column: number} of the real addresses, names and phone numbers of contacts still readable in the result. Columns kept on request are left out."""
        fake, found = self.fake, {}
        table, columns, checked, order = None, [], [], {}

        def note(column):
            found[f"{table}.{column}"] = found.get(f"{table}.{column}", 0) + 1
        phones = {k for k in fake.phones if len(k) >= 7} - {a + "555" + b for a, b in fake.phones.values()}
        for event in read_dump(stream):
            if event[0] == "copy":
                table = event[2]
                columns, plan = self.plan(table, event[3])
                order = {n: i for i, n in enumerate(event[3])}
                kinds = {i: k for i, _c, k in plan}
                checked = [(i, c, kinds.get(i)) for i, c in enumerate(columns) if c.text and c.name not in UNTOUCHED_COLUMNS and self.extra.get((table, c.name)) != "keep"
                           and not UNTOUCHED.match(table)]
            elif event[0] == "row":
                fields = event[1]
                if table == "ir_ui_view" and not ("website_id" in order and fields[order["website_id"]] != "\\N"):
                    continue
                for i, c, kind in checked:
                    if fields[i] in ("\\N", ""):
                        continue
                    value = unescape(fields[i])
                    for m in EMAIL.finditer(value) if "@" in value or "%40" in value else ():
                        key = f"{m.group(1)}@{m.group(3)}".lower()
                        if key in fake.emails and key not in fake.made:
                            note(c.name)
                            break
                    else:
                        if kind in ("text", "whole", "name", "email") and fake.names_in(value) != value:
                            note(c.name)
                        elif kind == "phone" and re.search(r"\d", value) and digits(value) in phones:
                            note(c.name)
        return found


# ------------------------------------------------------------------------------------------------------- PostgreSQL, sources
class Postgres:
    """Commands of PostgreSQL under the account PG_USER (runuser or sudo -n), or the current account when it is empty."""
    def __init__(self, user, verbose=False):
        self.prefix, self.verbose = [], verbose
        if user and pwd.getpwuid(os.geteuid()).pw_name != user:
            self.prefix = ["runuser", "-u", user, "--"] if os.geteuid() == 0 else ["sudo", "-n", "-u", user, "--"]

    def command(self, *args):
        cmd = self.prefix + list(args)
        if self.verbose:
            print("+ " + " ".join(cmd)[:300], file=sys.stderr, flush=True)
        return cmd

    def query(self, sql, database="postgres"):
        """Rows (lists of texts) or None when PostgreSQL does not answer."""
        try:
            r = subprocess.run(self.command("psql", "-X", "-At", "-F", "\x1f", "-v", "ON_ERROR_STOP=1", "-d", database, "-c", sql), stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                               stderr=subprocess.PIPE, universal_newlines=True, cwd="/", check=False)
        except OSError:
            return None
        self.error = r.stderr.strip()
        return [l.split("\x1f") for l in r.stdout.splitlines()] if r.returncode == 0 else None


def odoo_setting(key):
    module = load_module("_odoo_conf")
    try:
        path = module.trouver() if module else None
        value = module.valeur(path, key) if path else ""
    except Exception:
        return ""
    return "" if value.lower() in ("false", "none") else value


def choose_database(pg):
    """Without --db nor --input: the database of the configuration of Odoo, or the only Odoo database of the server."""
    rows = pg.query("SELECT datname FROM pg_database WHERE NOT datistemplate AND datname <> 'postgres' ORDER BY 1")
    if rows is None:
        raise AnonymizeError(fmt("PostgreSQL does not answer: run the program as root on the server of the database, or give an archive with --input FILE"))
    names = [r[0] for r in rows if re.fullmatch(r"[\w.-]+", r[0]) and (pg.query("SELECT to_regclass('public.ir_module_module') IS NOT NULL", r[0]) or [["f"]])[0][0] == "t"]
    configured = odoo_setting("db_name")
    if configured in names:
        return configured
    if len(names) == 1:
        return names[0]
    raise AnonymizeError(fmt("several Odoo databases, or none: choose one with --db NAME ({names})", names=", ".join(names) or "-"))


def find_filestore(database, folder):
    """Folder of the files of a live database: --filestore-dir, FILESTORE_DIR of odoo-backup.conf, data_dir of Odoo, usual places."""
    parents = [folder] if folder else []
    config = load_module("_config")
    if config:
        for path in (os.path.join(os.environ.get("NGINX_TOOLS_ETC_DEFAULT", "/etc/default"), "odoo-backup.conf"), os.path.expanduser("~/.odoo-backup.conf")):
            parents.append(config.lire_fichier(path).get("FILESTORE_DIR", ""))
    data_dir = odoo_setting("data_dir")
    parents += [os.path.join(data_dir, "filestore") if data_dir else "", "/opt/odoo/.local/share/Odoo/filestore", "/var/lib/odoo/filestore", "/var/lib/odoo/.local/share/Odoo/filestore"]
    parents += sorted(glob.glob("/home/*/.local/share/Odoo/filestore")) + [os.path.expanduser("~/.local/share/Odoo/filestore")]
    for parent in parents:
        if parent and os.path.isdir(os.path.join(parent, database)):
            return os.path.join(parent, database)
    return ""


class Source:
    """The text dump (opened as many times as needed), the manifest and the files of the database."""
    def __init__(self, work):
        self.work, self.zip, self.dump, self.files, self.manifest, self.name, self.dump_size = work, None, "", "", {}, "", 0

    def open_dump(self):
        raw = self.zip.open("dump.sql") if self.zip else open(self.dump, "rb")
        return io.TextIOWrapper(io.BufferedReader(raw, 1 << 20) if self.zip else raw, encoding="utf-8", errors="surrogateescape", newline="\n")

    def has_files(self):
        return bool(self.files) or bool(self.zip) and any(n.startswith("filestore/") for n in self.zip.namelist())

    def file(self, stored):
        """(size, opened file) of a file of the filestore, or None."""
        if not re.fullmatch(r"[\w./-]+", stored) or ".." in stored:
            return None
        try:
            return self.zip.open("filestore/" + stored) if self.zip else open(os.path.join(self.files, stored), "rb") if self.files else None
        except (KeyError, OSError):
            return None


def open_archive(path, work, pg):
    source = Source(work)
    source.name = re.sub(r"_\d{4}-\d\d-\d\d_\d{6}$", "", re.sub(r"\.(zip|sql|dump|tar(\.\w+)?|tgz|txz)$", "", os.path.basename(path)))
    try:
        with open(path, "rb") as f:
            start = f.read(8)
    except OSError as e:
        raise AnonymizeError(fmt("archive not readable: {error}", error=e))
    if start.startswith(b"age-encr"):
        raise AnonymizeError(fmt("this archive is encrypted (.age): decrypt it first (age -d -i KEY -o FILE.zip FILE.zip.age)"))
    if zipfile.is_zipfile(path):
        source.zip = zipfile.ZipFile(path)
        if "dump.sql" not in source.zip.namelist():
            raise AnonymizeError(fmt("dump.sql is not in the archive: this is not a backup of Odoo"))
        source.dump_size = source.zip.getinfo("dump.sql").file_size
        if "manifest.json" in source.zip.namelist():
            source.manifest = json.loads(source.zip.read("manifest.json").decode("utf-8"))
        return source
    if start.startswith(b"PGDMP"):
        source.dump = os.path.join(work, "dump.sql")
        cmd = ["pg_restore", "--no-owner", "--no-privileges", "-f", source.dump, path]
        if pg.verbose:
            print("+ " + " ".join(cmd), file=sys.stderr)
        r = subprocess.run(cmd, stdin=subprocess.DEVNULL, stderr=subprocess.PIPE, universal_newlines=True, check=False)
        if r.returncode:
            raise AnonymizeError(fmt("pg_restore cannot read this archive: {error}", error=r.stderr.strip()[:300]))
    elif tarfile.is_tarfile(path):
        folder = os.path.join(work, "archive")
        os.mkdir(folder, 0o700)
        with tarfile.open(path) as tar:
            for member in tar:
                name = os.path.normpath(member.name)
                if member.isfile() and not os.path.isabs(name) and not name.startswith("..") and (name in ("dump.sql", "manifest.json") or name.startswith("filestore/")):
                    target = os.path.join(folder, name)
                    os.makedirs(os.path.dirname(target), exist_ok=True)
                    with tar.extractfile(member) as src, open(target, "wb") as dst:
                        shutil.copyfileobj(src, dst, 1 << 20)
        source.dump = os.path.join(folder, "dump.sql")
        if not os.path.isfile(source.dump):
            raise AnonymizeError(fmt("dump.sql is not in the archive: this is not a backup of Odoo"))
        if os.path.isdir(os.path.join(folder, "filestore")):
            source.files = os.path.join(folder, "filestore")
        if os.path.isfile(os.path.join(folder, "manifest.json")):
            with open(os.path.join(folder, "manifest.json"), encoding="utf-8") as f:
                source.manifest = json.load(f)
    else:
        source.dump = path
    source.dump_size = os.path.getsize(source.dump)
    return source


def dump_database(database, work, pg, folder):
    source = Source(work)
    source.name, source.dump = database, os.path.join(work, "dump.sql")
    with open(os.open(source.dump, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as out, tempfile.TemporaryFile() as err:
        code = subprocess.call(pg.command("pg_dump", "--no-owner", "--no-privileges", "-d", database), stdin=subprocess.DEVNULL, stdout=out, stderr=err, cwd="/")
        err.seek(0)
        message = err.read().decode("utf-8", "replace").strip()
    if code:
        raise AnonymizeError(fmt("pg_dump failed: {error}", error=message[:400]))
    source.files, source.dump_size = find_filestore(database, folder), os.path.getsize(source.dump)
    return source


def dump_versions(source):
    """(version of the PostgreSQL server of the dump) from its first lines."""
    with source.open_dump() as f:
        for _n, line in zip(range(40), f):
            m = re.match(r"-- Dumped from database version (\d+)(?:\.(\d+))?", line)
            if m:
                return f"{m.group(1)}.{m.group(2) or 0}"
    return ""


def make_manifest(source, anonymizer, name, pg_version):
    major = ".".join(re.sub(r"^\D*", "", anonymizer.version).split(".")[:2])
    numbers = [int(n) for n in major.split(".") if n.isdigit()]
    base = {"odoo_dump": "1", "version": major, "version_info": numbers + [0, "final", 0, ""] if len(numbers) == 2 else [], "major_version": major, "pg_version": pg_version,
            "modules": anonymizer.modules}
    base.update({k: v for k, v in source.manifest.items() if k != "db_name"})
    base["db_name"] = name
    return base


def write_archive(source, anonymizer, target, name, pg_version):
    """The .zip of Odoo. Returns the number of files that the database names and that the source does not have."""
    missing = 0
    with zipfile.ZipFile(target, "w", zipfile.ZIP_DEFLATED, allowZip64=True) as z:
        info = zipfile.ZipInfo("dump.sql", time.localtime()[:6])
        info.compress_type, info.external_attr = zipfile.ZIP_DEFLATED, 0o600 << 16
        with z.open(info, "w", force_zip64=True) as raw, source.open_dump() as dump:
            out = io.TextIOWrapper(io.BufferedWriter(raw, 1 << 20), encoding="utf-8", errors="surrogateescape", newline="\n")
            anonymizer.rewrite(dump, out.write)
            out.flush()
            out.detach().detach()
        z.writestr("manifest.json", json.dumps(make_manifest(source, anonymizer, name, pg_version), indent=4))
        for stored in sorted(anonymizer.kept_files - set(anonymizer.placeholders)):
            f = source.file(stored)
            if f is None:
                missing += 1
                continue
            entry = zipfile.ZipInfo("filestore/" + stored, time.localtime()[:6])
            entry.compress_type, entry.external_attr = zipfile.ZIP_DEFLATED, 0o600 << 16
            with f, z.open(entry, "w", force_zip64=True) as dst:
                shutil.copyfileobj(f, dst, 1 << 20)
        for stored, content in sorted(anonymizer.placeholders.items()):
            z.writestr("filestore/" + stored, content)
    return missing


def import_test(archive, anonymizer, pg):
    """Import of the result into a temporary database, like Odoo does, as an ordinary account (no superuser), stopping at the FIRST error; then the rows of every table are
    counted. Returns (True / False / None when it cannot be done, detail). The temporary database and account are always deleted."""
    if not shutil.which("psql") or pg.query("SELECT 1") is None:
        return None, fmt("PostgreSQL does not answer on this machine")
    version = int((pg.query("SHOW server_version_num") or [["0"]])[0][0]) // 10000
    source_version = int((anonymizer.pg_version or "0").split(".")[0])
    if source_version > version:
        return None, fmt("PostgreSQL {here} here is older than the one of the source ({there})", here=version, there=source_version)
    folder = (pg.query("SHOW data_directory") or [[""]])[0][0]
    if os.path.isdir(folder) and shutil.disk_usage(folder).free < anonymizer.dump_size * 2:
        return None, fmt("not enough free space for PostgreSQL ({free} free)", free=size(shutil.disk_usage(folder).free))
    name = f"anonymize_test_{os.getpid()}"
    created = []
    try:
        for kind, sql in (("ROLE", f"CREATE ROLE {name} NOLOGIN"), ("DATABASE", f"CREATE DATABASE {name} OWNER {name} TEMPLATE template0 ENCODING 'UTF8' LC_COLLATE 'C'")):
            if pg.query(sql) is None:
                return None, fmt("temporary database refused by PostgreSQL: {error}", error=pg.error[:200])
            created.insert(0, kind)
        trusted = {r[0] for r in pg.query("SELECT DISTINCT name FROM pg_available_extension_versions WHERE trusted") or []}
        for extension in [e for e in anonymizer.structure.extensions if e not in trusted and e not in ADMIN_EXTENSIONS and e != "plpgsql"]:
            anonymizer.superuser_extensions.append(extension)
            if pg.query(f'CREATE EXTENSION IF NOT EXISTS "{extension}" WITH SCHEMA public', name) is None:
                return None, fmt("extension {name} not available here: {error}", name=extension, error=pg.error[:200])
        with tempfile.TemporaryFile() as err, zipfile.ZipFile(archive) as z, z.open("dump.sql") as dump:
            p = subprocess.Popen(pg.command("psql", "-X", "-q", "-v", "ON_ERROR_STOP=1", "-d", name, "-c", f"SET ROLE {name}", "-f", "-"), stdin=subprocess.PIPE,
                                 stdout=subprocess.DEVNULL, stderr=err, cwd="/")
            try:
                shutil.copyfileobj(dump, p.stdin, 1 << 20)
                p.stdin.close()
            except BrokenPipeError:                       # psql stopped at an error: read below
                pass
            code = p.wait()
            err.seek(0)
            message = err.read().decode("utf-8", "replace").strip()
        if code or re.search(r"ERROR:|FATAL:|invalid command", message):
            return False, message[:1500]
        tables = [t for t in sorted(anonymizer.written) if t in anonymizer.structure.columns]
        rows = pg.query(" UNION ALL ".join(f"SELECT '{t}', count(*) FROM ONLY public.\"{t}\"" for t in tables if t not in anonymizer.other_schemas), name)
        if rows is None:
            return False, pg.error[:500]
        wrong = [f"{t}: {n} / {anonymizer.written[t]}" for t, n in rows if int(n) != anonymizer.written[t]]
        if wrong:
            return False, fmt("rows missing after the import: {tables}", tables=", ".join(wrong[:10]))
        return True, fmt("{tables} tables, {rows} rows", tables=len(rows), rows=sum(int(n) for _t, n in rows))
    finally:
        for kind in created:
            pg.query(f"DROP {kind} IF EXISTS {name}")


# ------------------------------------------------------------------------------------------------------------------ program
def parse_columns(text):
    """« table.column:kind, ... » -> {(table, column): kind}."""
    res = {}
    for item in re.split(r"[\s,;]+", text or ""):
        if not item:
            continue
        m = re.fullmatch(r"(\w+)\.(\w+):(\w+)", item)
        if not m or m.group(3) not in KINDS:
            raise AnonymizeError(fmt("--columns: « {item} » is not TABLE.COLUMN:KIND (kinds: {kinds})", item=item, kinds=", ".join(KINDS)))
        res[(m.group(1), m.group(2))] = m.group(3)
    return res


def progress_line():
    last = [time.time()]

    def show(table, rows):
        if time.time() - last[0] >= 5:
            last[0] = time.time()
            say("     table {table}, {rows} rows...", table=table, rows=rows)
    return show


def give_to_caller(path):
    """Under sudo, the result belongs to the person who ran it, so that it can be copied to the other server."""
    if os.geteuid() == 0 and os.environ.get("SUDO_UID", "").isdigit():
        os.chown(path, int(os.environ["SUDO_UID"]), int(os.environ.get("SUDO_GID", "-1")))


def prepare_destination(dest):
    try:
        if not os.path.isdir(dest):
            os.makedirs(dest, 0o711)
            os.chmod(dest, 0o711)
        work = tempfile.mkdtemp(prefix=".partial-", dir=dest)          # 0700: the dump of the real database goes through it
    except OSError as e:
        raise AnonymizeError(fmt("folder of the results not writable: {error} (run as root, or choose another one with --dest DIR)", error=e))
    return work


def run(args):
    database = args.db if not args.input else ""
    extra = parse_columns(args.columns)
    domain = (args.email_domain or DOMAIN_DEFAULT).lower().strip("@")
    if not re.fullmatch(r"[a-z0-9-]+(\.[a-z0-9-]+)*\.[a-z]{2,}", domain):
        raise AnonymizeError(fmt("--email-domain: « {domain} » is not a domain name", domain=domain))
    if (args.filestore or "safe") not in ("safe", "all"):
        raise AnonymizeError(fmt("--filestore: safe or all"))
    pg = Postgres("postgres" if args.pg_user is None else args.pg_user, args.verbose)
    dest = os.path.abspath(args.dest or DEST_DEFAULT)
    if not args.input:
        database = database or choose_database(pg)
        rows = pg.query(f"SELECT pg_database_size('{database}')") if re.fullmatch(r"[\w.-]+", database) else None
        if not rows:
            raise AnonymizeError(fmt("database {name} not found, or PostgreSQL does not answer (run as root)", name=database))
        work = prepare_destination(dest)
        if shutil.disk_usage(work).free < int(rows[0][0]) * 1.5:
            os.rmdir(work)
            raise AnonymizeError(fmt("not enough free space in {folder}: {need} needed", folder=dest, need=size(int(rows[0][0]) * 1.5)))
    else:
        if not os.path.isfile(args.input):
            raise AnonymizeError(fmt("archive not readable: {error}", error=args.input))
        work = prepare_destination(dest)
    try:
        return convert(args, database, extra, domain, pg, dest, work)
    finally:
        shutil.rmtree(work, ignore_errors=True)


def convert(args, database, extra, domain, pg, dest, work):
    if database:
        say("[1/5] Reading the database {name} (pg_dump, read only)", name=database)
        source = dump_database(database, work, pg, args.filestore_dir)
    else:
        say("[1/5] Opening the archive {name}", name=args.input)
        source = open_archive(args.input, work, pg)
    if args.filestore_dir and not source.zip and not source.files and args.input:
        source.files = args.filestore_dir
    keep = [u for u in re.split(r"[\s,;]+", args.keep_users or "") if u]
    a = Anonymizer(domain, keep, args.keep_addresses, args.clear_messages, args.filestore or "safe", extra, progress_line())
    a.pg_version, a.dump_size, a.superuser_extensions = dump_versions(source), source.dump_size, []

    say("[2/5] Looking for the contacts ({size} of SQL)", size=size(source.dump_size))
    with source.open_dump() as f:
        a.learn(f)
    ok("Odoo {version}, PostgreSQL {pg}: {partners} contacts, {users} users, {tables} tables", version=".".join(a.version.split(".")[:2]) or "?", pg=a.pg_version or "?",
       partners=len(a.partners), users=len(a.users), tables=len(a.rows))
    unknown = [f"{t}.{c}" for t, c in a.extra if t not in a.rows] + a.unknown_columns
    if unknown:
        raise AnonymizeError(fmt("--columns: not in this database: {names}", names=", ".join(sorted(unknown))))
    if not source.has_files():
        attn("no filestore in the source: the images and the style sheets of the website will be missing on the other server (--filestore-dir DIR)")
    if args.dry_run:
        say("Simulation (--dry-run): nothing written.")
        return 0

    say("[3/5] Writing the anonymized copy")
    name = f"{re.sub(r'[^A-Za-z0-9_.-]', '_', source.name)}_anonymized"
    partial = os.path.join(work, "result.zip")
    missing = write_archive(source, a, partial, name, a.pg_version)
    ok("{names} names, {emails} e-mail addresses, {phones} phone numbers replaced in {tables} tables", names=len(a.fake.names), emails=len(a.fake.emails), phones=len(a.fake.phones),
       tables=len(a.changed))
    ok("{replaced} photos and documents replaced, {kept} files of the website kept", replaced=a.replaced_files, kept=len(a.kept_files) - missing)
    if missing and source.has_files():
        attn("{n} files named by the database are already missing in the source", n=missing)
    if a.emptied:
        ok("rows removed (keys, sessions, logs): {tables}", tables=", ".join(f"{t} {n}" for t, n in sorted(a.emptied.items())))

    say("[4/5] Looking for real values left in the copy")
    with zipfile.ZipFile(partial) as z, z.open("dump.sql") as raw:
        found = a.residues(io.TextIOWrapper(io.BufferedReader(raw, 1 << 20), encoding="utf-8", errors="surrogateescape", newline="\n"))
    if found:
        fail("real names, addresses or phone numbers still in: {columns}", columns=", ".join(f"{c} ({n})" for c, n in sorted(found.items())))
        print("         " + fmt("No archive kept. Add these columns to --columns, for example TABLE.COLUMN:clear."), flush=True)
        return 1
    ok("no real name, address or phone number of a contact found")

    say("[5/5] Real import into a temporary database")
    if args.no_import_test:
        skip("import not tested (--no-import-test)")
        tested = None
    else:
        tested, detail = import_test(partial, a, pg)
        if tested is False:
            fail("the import fails, no archive kept: {error}", error=detail)
            return 1
        if tested is None:
            attn("import NOT tested: {reason}", reason=detail)
        else:
            ok("import without any error: {detail}", detail=detail)
    if a.superuser_extensions:
        attn("extensions that only the PostgreSQL superuser can create on the other server: {names}", names=", ".join(a.superuser_extensions))

    final = os.path.join(dest, f"{name}_{datetime.datetime.now().strftime('%Y-%m-%d_%H%M%S')}.zip")
    os.chmod(partial, 0o600)
    digest = hashlib.sha256()
    with open(partial, "rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            digest.update(block)
    os.rename(partial, final)
    with open(os.open(final + ".sha256", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w", encoding="utf-8") as f:
        f.write(f"{digest.hexdigest()}  {os.path.basename(final)}\n")
    give_to_caller(final)
    give_to_caller(final + ".sha256")

    print()
    say("Result: {file} ({size})", file=final, size=size(os.path.getsize(final)))
    logins = ([a.admin_login] if a.admin_login else []) + [a.users[u]["login"] for u in sorted(a.kept_logins) if (a.users[u]["login"] or "").lower() in a.keep_users]
    if logins:
        say("Accounts that can log in on the other server, with their present password: {logins}", logins=", ".join(logins))
    else:
        attn("no account can log in: the administrator account of Odoo is archived in the source. Run again with --keep-users LOGIN.")
    say("Import on the other server (PostgreSQL {version} or newer):", version=(a.pg_version or "?").split(".")[0])
    print(f"  odoo-backup.sh --restore {os.path.basename(final)} --db {name}")
    say("  or the page /web/database/manager of Odoo, button Restore, box « Neutralize » checked (scheduled actions and connectors stopped).")
    say("Limit: a first name alone in a message (« Hello Jean ») and the names of people who are not contacts are not recognized; --clear-messages empties the messages.")
    return 0


def changelog_section(path, key):
    """Section of this program in CHANGELOG.md (from its "## <file name>" heading to the next "## " heading)."""
    with open(path, encoding="utf-8") as f:
        lines = f.read().splitlines(True)
    start = next((i for i, l in enumerate(lines) if l.strip() == "## " + key), None)
    if start is None:
        return ""
    end = next((i for i in range(start + 1, len(lines)) if lines[i].startswith("## ")), len(lines))
    return "".join(lines[start:end])


def show_changelog():
    signal.signal(signal.SIGPIPE, signal.SIG_DFL)          # "| head": silent stop, like cat
    try:
        text = changelog_section(CHANGELOG_FILE, "db-anonymize.py")
    except OSError:
        print(fmt("Changelog not found: {file}", file=CHANGELOG_FILE), file=sys.stderr)
        return 1
    if colors_wanted():
        text = re.sub(r"(\d+\.\d+\.\d{8}\.\d{6})", "\x1b[1;36m\\1\x1b[0m", text)
    sys.stdout.write(text)
    sys.stdout.flush()
    return 0


class SortedHelp(argparse.HelpFormatter):
    """Help options in ALPHABETICAL order (long name, without dashes)."""
    @staticmethod
    def _key(action):
        return (action.option_strings or [action.dest])[-1].lstrip("-").lower()

    def add_usage(self, usage, actions, groups, prefix=None):
        return super().add_usage(usage, actions if groups else sorted(actions, key=self._key), groups, prefix)

    def add_arguments(self, actions):
        return super().add_arguments(sorted(actions, key=self._key))


class LocalizedArgumentParser(argparse.ArgumentParser):
    """Fallback parser (apps/_i18n.py missing): options in alphabetical order, English messages."""
    def __init__(self, *args, **kwargs):
        kwargs.setdefault("formatter_class", SortedHelp)
        super().__init__(*args, **kwargs)


MENU_ENTREES = [
    (["--dry-run"], "Show what would be anonymized", "Show what would be anonymized", False),
    ([], "Make the anonymized copy", "Make the anonymized copy", True),
    (["--clear-messages"], "Make the anonymized copy, messages emptied", "Make the anonymized copy, messages emptied", True),
]


def apply_common_options(args, program):
    """Common options --theme (apps/_theme.py) and -v/--verbose (apps/_verbose.py). A missing module changes nothing."""
    try:
        load_module("_theme").install(getattr(args, "theme", None), program, getattr(args, "config", None))
    except (OSError, ImportError, AttributeError):
        pass


def main():
    parser = (I18N.parser if I18N else LocalizedArgumentParser)(
        description="Anonymized copy of an Odoo database (names, e-mail addresses and phone numbers of all the contacts), tested and ready to import on a development server.")
    parser.add_argument("--changelog", action="store_true", help="Show the change log")
    parser.add_argument("--color", choices=("auto", "always", "never"), default=None, metavar="WHEN",
                        help="Colors: auto = on a terminal only (default); always = in a pipe or a file as well (--color always | less -R); never = none (COLOR in the configuration file or in app-default.conf)")
    parser.add_argument("--clear-messages", action="store_true", help="Empty the text of all the messages and e-mails (discussions, history of the records)")
    parser.add_argument("--columns", default=None, metavar="LIST",
                        help="Rules for the columns of your own modules: TABLE.COLUMN:KIND, separated by commas; kinds: clear, email, keep, name, phone, text")
    parser.add_argument("-c", "--config", metavar="FILE", help="Configuration file to read ALONE (otherwise: /etc/default/db-anonymize.conf, then ~/.db-anonymize.conf)")
    parser.add_argument("--config-merge", action="store_true", help="Rewrite the configuration file from the new default configuration, keeping the values set (copy FILE.bak-YYYYMMDD-HHMMSS), then exit")
    parser.add_argument("--db", default=None, metavar="NAME", help="Odoo database of this server to copy (default: the one of the configuration of Odoo); it is only read")
    parser.add_argument("--dest", default=None, metavar="DIR", help="Folder of the results (default: /var/lib/db-anonymize)")
    parser.add_argument("--dry-run", action="store_true", help="Read the source and show what it holds, write no archive")
    parser.add_argument("--email-domain", default=None, metavar="DOMAIN", help="Domain of the false addresses (default: example.com, which receives no mail)")
    parser.add_argument("--filestore", default=None, metavar="safe|all",
                        help="Files: safe (default) keeps the images of the website and replaces photos of people and uploaded documents; all keeps every file as is")
    parser.add_argument("--filestore-dir", default=None, metavar="DIR", help="Folder that contains the filestores (default: found by itself)")
    parser.add_argument("--input", default=None, metavar="FILE", help="Existing archive to anonymize instead of a database: .zip or .tar.xz of odoo-backup.sh or Odoo, .sql, .dump")
    parser.add_argument("--keep-addresses", action="store_true", help="Keep the streets of the contacts (removed by default; city, postal code and country are always kept)")
    parser.add_argument("--keep-users", default=None, metavar="LOGINS", help="Users kept as they are (name, address, password), separated by commas: your own account, to log in on the other server")
    parser.add_argument("--lang", choices=I18N.disponibles if I18N else ["en"], metavar="LANG", help="Display language: en or fr (default: from LC_ALL / LC_MESSAGES / LANG)")
    parser.add_argument("--menu", action="store_true", help="interactive menu of the common operations (dialog if installed; terminal required)")
    parser.add_argument("--no-import-test", action="store_true", help="Do not import the result into a temporary database at the end")
    parser.add_argument("--pg-user", default=None, metavar="USER", help="System account of PostgreSQL (default: postgres; empty: the current account)")
    parser.add_argument("--report-err", action="store_true", help="Print at the end an error report to copy and paste (program, version, server, failures, warnings)")
    parser.add_argument("--theme", type=int, choices=(0, 1, 2, 3, 4), default=None, metavar="N",
                        help="Color theme: 0 = the colors of the terminal (default); 1 = dark background; 2 = light background; 3 = dark background, high contrast; 4 = light background, high contrast (THEME in the configuration file or in app-default.conf)")
    parser.add_argument("-v", "--verbose", action="store_true", help="Show each external command run")
    parser.add_argument("--version", action="version", version=f"db-anonymize.py version {__version__}")
    if "--version" not in sys.argv[1:]:                     # first line of EVERY run, even --help: name and version
        print(f"db-anonymize.py v{__version__}", flush=True)
    schema = dict(SCHEMA_CONFIG, VERBOSE=("verbose", bool))
    defaults, problems = I18N.defauts(parser, schema) if I18N else ({}, [])
    args = parser.parse_args()
    apply_common_options(args, "db-anonymize")
    if args.menu:
        _menu = load_module("_menu")
        _menu.menu(os.path.abspath(__file__), sys.argv[1:], MENU_ENTREES, traduire=I18N.tr if I18N else None, langue=I18N.langue if I18N else "en",
                   configuration=_menu.configuration_de(SCRIPT_DIR, "db-anonymize", sys.argv[1:]), nom=f"db-anonymize.py v{__version__}")
    if args.config and not os.path.isfile(args.config):
        parser.error(f"configuration file not found: {args.config}")
    if I18N:
        I18N.afficher_configuration(defaults, problems)
    if args.config_merge:
        sys.path.insert(0, os.path.join(SCRIPT_DIR, "apps"))
        import _config
        sys.exit(_config.fusionner_cli(SCRIPT_NAME, args.config, I18N.langue if I18N else "en"))
    if args.changelog:
        return show_changelog()
    if args.db and args.input and "--db" in " ".join(sys.argv[1:]):
        parser.error(fmt("--db and --input: choose one source"))
    # Missing software (apps/_requis.py). psql and pg_dump belong to PostgreSQL: never installed by this program.
    _requis = os.path.join(SCRIPT_DIR, "apps", "_requis.py")
    if os.path.isfile(_requis):
        subprocess.run([sys.executable, _requis, "--program", "db-anonymize.py", "--lang", I18N.langue if I18N else "en", "runuser:util-linux:commands under the PostgreSQL account"], check=False)
    os.nice(10)                                              # the production server keeps the priority
    try:
        return run(args)
    except AnonymizeError as e:
        print(f"{color('31', '[FAIL]')} {e}", file=sys.stderr)
        return 1


def protected_main():
    """main() protected: Ctrl-C and a stop order end cleanly (temporary database and files deleted)."""
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(143))
    try:
        return main()
    except KeyboardInterrupt:
        print("\n" + fmt("Interrupted (Ctrl-C)."), file=sys.stderr)
        return 130


def launch_with_report(function):
    """--report-err: paste-ready error report at the end of the run (apps/_rapport.py, if next to this file)."""
    if "--report-err" in sys.argv[1:] and not {"-h", "--help", "--version", "--changelog"} & set(sys.argv[1:]):
        module = load_module("_rapport")
        if module:
            return module.lancer(function, os.path.basename(__file__), __version__, SCRIPT_DIR)
    return function()


if __name__ == "__main__":
    try:
        sys.exit(launch_with_report(protected_main))
    except BrokenPipeError:
        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
        sys.exit(0)
