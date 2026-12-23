"""db-anonymize.py: anonymized copy of an Odoo database.

The dump below has the real shapes of Odoo 18 (types, unique constraints, foreign keys, inheritance, JSON columns) and the traps met while writing the program: an address in
capital letters, in a link (%40), after a line break in JSON, an image logo@2x.png, a name in HTML, grants to a role that does not exist on the other server...
The import test runs in a private PostgreSQL cluster of the temporary folder (initdb): the PostgreSQL of the server is never contacted.
"""
ENVIRONNEMENT = "odoo"
import glob
import hashlib
import importlib.util
import io
import json
import os
import pwd
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
import zipfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PROG = os.path.join(ROOT, "db-anonymize.py")
PNG = hashlib.sha1(b"photo of Marie").hexdigest()
LOGO = hashlib.sha1(b"image of the website").hexdigest()

TABLES = {
    "ir_model_data": ("id integer NOT NULL, module character varying NOT NULL, name character varying NOT NULL, model character varying NOT NULL, res_id integer", [
        (1, "base", "user_root", "res.users", 1), (2, "base", "user_admin", "res.users", 2), (3, "base", "public_user", "res.users", 3), (4, "base", "partner_root", "res.partner", 2),
        (5, "base", "main_partner", "res.partner", 1)]),
    "ir_module_module": ("id integer NOT NULL, name character varying NOT NULL, state character varying(16), latest_version character varying, author character varying", [
        (1, "base", "installed", "18.0.1.3", "Odoo S.A."), (2, "web", "installed", "18.0.1.0", "Marie Tremblay <marie.tremblay@poste.example.net>"), (3, "sale", "uninstalled", None, None)]),
    "ir_actions": ("id integer NOT NULL, name jsonb", []),
    "res_partner": ("id integer NOT NULL, name character varying, complete_name character varying, email character varying, email_normalized character varying, phone character varying, "
                    "mobile character varying, phone_sanitized character varying, is_company boolean, parent_id integer, commercial_company_name character varying, street character varying, "
                    "city character varying, vat character varying, comment text, type character varying, partner_latitude numeric NOT NULL, "
                    "CONSTRAINT res_partner_check_name CHECK ((((type)::text <> 'contact'::text) OR (name IS NOT NULL)))", [
        (1, "Rencontres Linux", "Rencontres Linux", "marie.tremblay@poste.example.net", "marie.tremblay@poste.example.net", None, None, None, "t", None, "Rencontres Linux", "1 rue du Port", "Québec", None, None, "contact", 1),
        (2, "OdooBot", "OdooBot", "odoobot@example.com", "odoobot@example.com", None, None, None, "f", None, None, None, None, None, None, "contact", 0),
        (3, "Public user", "Public user", None, None, None, None, None, "f", None, None, None, None, None, None, "contact", 0),
        (7, "Marie Tremblay", "Garage Untel inc., Marie Tremblay", "Marie.Tremblay@poste.example.net", "marie.tremblay@poste.example.net", "514 987-6543", "(418) 987-1234 poste 5", "+15149876543", "f", 8,
         "Garage Untel inc.", "12 rue Secrète", "Montréal", "123456789", "<p>Appeler Marie&nbsp;Tremblay ou Jean O'Neil au 418-987-1234</p>", "contact", 45.5),
        (8, "Garage Untel inc.", "Garage Untel inc.", "info@garage-untel.ca", "info@garage-untel.ca", "+33 6 12 34 56 78", None, "+33612345678", "t", None, "Garage Untel inc.", None, None, None, None, "contact", 0),
        (9, "Jean O'Neil", "Jean O'Neil", "jean.oneil@poste,net", None, "n/a", None, None, "f", None, None, None, None, None, "tab\there\\back\nline", "contact", 0),
        (10, None, "Garage Untel inc., Adresse de facturation", None, None, None, None, None, "f", 8, "Garage Untel inc.", None, None, None, None, "invoice", 0),
        (11, "Martin", "Martin", "martin@linux.org", "martin@linux.org", "", None, None, "f", None, None, None, None, None, "", "contact", 0)]),
    "res_company": ("id integer NOT NULL, name character varying NOT NULL, partner_id integer NOT NULL, email character varying, phone character varying", [
        (1, "Rencontres Linux", 1, "marie.tremblay@poste.example.net", None)]),
    "res_users": ("id integer NOT NULL, login character varying(64) NOT NULL, password character varying, partner_id integer NOT NULL, active boolean, share boolean, signature text, "
                  "totp_secret character varying", [
        (1, "__system__", None, 2, "f", "f", None, None), (2, "marie.tremblay@poste.example.net", "$pbkdf2$ADMIN", 7, "t", "f", "<p>Marie</p>", "TOTPMARIE"),
        (3, "public", "", 3, "f", "t", None, None), (4, "martin@linux.org", "$pbkdf2$MARTIN", 11, "t", "f", "<p>Martin</p>", "TOTPMARTIN"),
        (5, "Martin@linux.org", "$pbkdf2$OTHER", 11, "t", "t", None, None), (6, "admin", "$pbkdf2$FAKEADMIN", 9, "t", "t", None, None)]),
    "res_users_apikeys": ("id integer NOT NULL, name character varying NOT NULL, user_id integer, key character varying", [(1, "script", 2, "APIKEYSECRET")]),
    "res_partner_bank": ("id integer NOT NULL, acc_number character varying NOT NULL, sanitized_acc_number character varying, acc_holder_name character varying, partner_id integer", [
        (1, "815-1234 5678", "81512345678", "Marie Tremblay", 7)]),
    "mail_message": ("id integer NOT NULL, subject character varying, body text, email_from character varying, reply_to character varying, message_id character varying, record_name character varying", [
        (1, "Bonjour MARIE TREMBLAY", "<p>Marie Tremblay (<a href=\"mailto:marie.tremblay%40poste.example.net\">marie.tremblay@poste.example.net</a>, <a href=\"tel:5149876543\">514.987.6543</a>)"
            "<img src=\"/web/logo@2x.png\"> 2026-12-23 08:50, inconnu@ailleurs.org 450-111-2222</p>", "\"Marie Tremblay\" <marie.tremblay@poste.example.net>",
         "Rencontres Linux <info@rencontres.example.org>", "<123.456-openerp-7-res.partner@serveur>", "Martin"),
        (2, None, "", "martin@linux.org", None, None, None)]),
    "mail_blacklist": ("id integer NOT NULL, email character varying NOT NULL", [(1, "martin@linux.org"), (2, "Martin@linux.org"), (3, "MARTIN@linux.org")]),
    "phone_blacklist": ("id integer NOT NULL, number character varying NOT NULL", [(1, "+15149876543"), (2, "+33612345678")]),
    "event_registration": ("id integer NOT NULL, name character varying, email character varying, phone character varying, properties jsonb, partner_id integer", [
        (1, "Luc Visiteur", "luc@visiteur.org", "5145550199", json.dumps({"note": "avec\nluc@visiteur.org\nLuc Visiteur \"ami\"", "n": 1.50}, ensure_ascii=False), None)]),
    "mail_template": ("id integer NOT NULL, email_from character varying, body_html jsonb", [(1, "{{ object.email_from or user.email }}", '{"fr_CA": "<p>Écrire à info@garage-untel.ca</p>"}')]),
    "ir_config_parameter": ("id integer NOT NULL, key character varying NOT NULL, value text NOT NULL", [
        (1, "database.secret", "OLDSECRET"), (2, "mail.web_push_vapid_private_key", "VAPID"), (3, "web.base.url", "https://www.example.org"), (4, "x.api_key", "XKEY")]),
    "ir_mail_server": ("id integer NOT NULL, name character varying NOT NULL, smtp_user character varying, smtp_pass character varying, active boolean", [(1, "Gmail", "marie.tremblay@poste.example.net", "SMTPPASS", "t")]),
    "ir_attachment": ("id integer NOT NULL, name character varying NOT NULL, res_model character varying, res_field character varying, res_id integer, public boolean, type character varying NOT NULL, "
                      "url character varying, store_fname character varying, db_datas bytea, checksum character varying(40), file_size integer, mimetype character varying, index_content text", [
        (1, "image_1920", "res.partner", "image_1920", 7, "f", "binary", None, f"{PNG[:2]}/{PNG}", None, PNG, 14, "image/png", None),
        (2, "fond.jpg", "ir.ui.view", None, 0, "t", "binary", None, f"{LOGO[:2]}/{LOGO}", None, LOGO, 20, "image/jpeg", None),
        (3, "CV Marie Tremblay.pdf", "mail.compose.message", None, 0, "f", "binary", None, None, "\\x4142", "x", 2, "application/pdf", "CV de Marie Tremblay")]),
    "website_page": ("id integer NOT NULL, x_contact character varying(12), pin character varying", [(1, "secret code", "1")]),
}
KEYS = {"res_users": ["login"], "mail_blacklist": ["email"], "phone_blacklist": ["number"], "ir_config_parameter": ["key"], "res_partner_bank": ["sanitized_acc_number", "partner_id"]}


def field(value):
    if value is None:
        return "\\N"
    return str(value).replace("\\", "\\\\").replace("\t", "\\t").replace("\n", "\\n").replace("\r", "\\r")


def names_of(definition):
    return [c.split(" ")[0] for c in re.split(r", (?=\w+ (?:integer|character|text|jsonb|boolean|numeric|bytea|CONSTRAINT)|CONSTRAINT)", definition) if not c.startswith("CONSTRAINT")]


def dump(tables=None):
    out = ["-- PostgreSQL database dump", "", "\\restrict abcDEF123", "", "-- Dumped from database version 13.4 (Debian)", "", "SET statement_timeout = 0;", "SET transaction_timeout = 0;",
           "SET client_encoding = 'UTF8';", "SELECT pg_catalog.set_config('search_path', '', false);", "", "CREATE SCHEMA public;", "",
           "COMMENT ON EXTENSION plpgsql IS 'PL/pgSQL procedural language';", "CREATE EXTENSION IF NOT EXISTS pg_stat_statements WITH SCHEMA public;", ""]
    tables = tables or TABLES
    for name, (definition, _rows) in tables.items():
        columns = re.split(r", (?=\w+ (?:integer|character|text|jsonb|boolean|numeric|bytea)|CONSTRAINT)", definition)
        out += [f"CREATE TABLE public.{name} ("] + ["    " + c + ("," if i < len(columns) - 1 else "") for i, c in enumerate(columns)] + [");", "", f"ALTER TABLE public.{name} OWNER TO nobody_here;", ""]
    out += ["CREATE TABLE public.ir_act_window (", "    res_model character varying", ")", "INHERITS (public.ir_actions);", ""]
    for name, (definition, rows) in tables.items():
        out += [f"COPY public.{name} ({', '.join(names_of(definition))}) FROM stdin;"] + ["\t".join(field(v) for v in row) for row in rows] + ["\\.", "", ""]
    out += ["COPY public.ir_act_window (id, name, res_model) FROM stdin;", '1\t{"en_US": "Contacts"}\tres.partner', "\\.", ""]
    for name in tables:
        out += [f"ALTER TABLE ONLY public.{name}", f"    ADD CONSTRAINT {name}_pkey PRIMARY KEY (id);", ""]
    for name, columns in KEYS.items():
        out += [f"CREATE UNIQUE INDEX {name}_uniq ON public.{name} USING btree ({', '.join(columns)});", ""]
    out += ["ALTER TABLE ONLY public.res_users", "    ADD CONSTRAINT res_users_partner_id_fkey FOREIGN KEY (partner_id) REFERENCES public.res_partner(id) ON DELETE RESTRICT;", "",
            "GRANT SELECT ON TABLE public.res_partner TO grafana;", "REVOKE ALL ON SCHEMA public FROM PUBLIC;", "", "--", "-- PostgreSQL database dump complete", "--", "", "\\unrestrict abcDEF123", ""]
    return "\n".join(out) + "\n"


def parse(text):
    """{table: [{column: value}]} of a dump."""
    res, table = {}, None
    unescape = {"n": "\n", "t": "\t", "r": "\r", "\\": "\\"}
    for line in text.split("\n"):
        m = re.match(r"COPY public\.(\w+) \((.*)\) FROM stdin;", line)
        if m:
            table, columns = m.group(1), m.group(2).split(", ")
            res[table] = []
        elif line == "\\.":
            table = None
        elif table:
            res[table].append({c: None if v == "\\N" else re.sub(r"\\(.)", lambda m: unescape[m.group(1)], v) for c, v in zip(columns, line.split("\t"))})
    return res


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="test-rlq-anonymize-")
        self.addCleanup(self.tmp.cleanup)
        self.d = self.tmp.name
        self.env = dict(os.environ, HOME=self.d, LANG="en_US.UTF-8", LC_ALL="en_US.UTF-8", NGINX_TOOLS_ETC_DEFAULT=os.path.join(self.d, "etc"), NGINX_TOOLS_CONFIG_CREER="0")
        for name in ("SUDO_UID", "SUDO_GID", "DB_ANONYMIZE_LANG", "NGINX_TOOLS_CONFIG_VUE"):
            self.env.pop(name, None)

    def archive(self, text=None):
        path = os.path.join(self.d, "prod_2026-12-23_020000.zip")
        with zipfile.ZipFile(path, "w") as z:
            z.writestr("dump.sql", text or dump())
            z.writestr("manifest.json", json.dumps({"db_name": "prod", "version": "18.0", "major_version": "18.0", "pg_version": "13.4", "modules": {"base": "18.0.1.3"}}))
            z.writestr(f"filestore/{PNG[:2]}/{PNG}", b"photo of Marie")
            z.writestr(f"filestore/{LOGO[:2]}/{LOGO}", b"image of the website")
            z.writestr("filestore/ff/ffff", b"file forgotten by the database")
        return path

    def run_it(self, *args, env=None):
        return subprocess.run([sys.executable, PROG, "--dest", os.path.join(self.d, "out"), *args], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, universal_newlines=True,
                              encoding="utf-8", env=env or self.env, timeout=300)

    def result(self, *args, text=None):
        r = self.run_it("--input", self.archive(text), "--no-import-test", *args)
        self.assertEqual(r.returncode, 0, r.stdout)
        path = glob.glob(os.path.join(self.d, "out", "*.zip"))
        self.assertEqual(len(path), 1, r.stdout)
        self.zip = zipfile.ZipFile(path[0])
        self.addCleanup(self.zip.close)
        self.sql = self.zip.read("dump.sql").decode("utf-8")
        self.out = r.stdout
        return parse(self.sql)


class Replacements(Base):
    def test_nothing_real_is_left(self):
        self.result()
        rest = re.sub(r"(?s)COPY public\.ir_module_module .*?\n\\\.\n", "", self.sql)       # author of a module: public information, not touched
        for real in ("tremblay", "o'neil", "oneil", "garage", "untel", "visiteur", "987-6543", "9876543", "987.6543", "987-1234", "12 34 56", "33612345678", "martin", "inconnu@", "111-2222",
                     "Secrète", "123456789", "APIKEYSECRET", "TOTPMARTIN", "SMTPPASS", "VAPID", "OLDSECRET", "XKEY", "MARTIN", "815-1234", "81512345678"):
            self.assertNotIn(real.lower(), rest.lower().replace("$pbkdf2$admin", ""), real)

    def test_consistent_everywhere(self):
        d = self.result()
        marie = next(p for p in d["res_partner"] if p["id"] == "7")
        self.assertRegex(marie["name"], r"^\S+ \S+ 7$")
        self.assertEqual(marie["email_normalized"], "contact7@example.com")
        self.assertEqual(marie["email"].lower(), "contact7@example.com")
        self.assertNotEqual(marie["email"], marie["email_normalized"])
        m = d["mail_message"][0]
        self.assertEqual(m["email_from"], f'"{marie["name"]}" <contact7@example.com>')
        self.assertIn(marie["name"], m["subject"])
        self.assertIn("mailto:contact7%40example.com", m["body"])
        self.assertIn("logo@2x.png", m["body"])
        self.assertIn("2026-12-23 08:50", m["body"])
        self.assertEqual(m["message_id"], "<123.456-openerp-7-res.partner@serveur>")
        self.assertRegex(m["record_name"], r" 11$")
        self.assertTrue(m["reply_to"].startswith('"Rencontres Linux" <'), m["reply_to"])
        self.assertEqual(marie["phone_sanitized"], re.sub(r"[^+\d]", "", marie["phone"]))
        self.assertEqual(d["phone_blacklist"][0]["number"], marie["phone_sanitized"])
        garage = next(p for p in d["res_partner"] if p["id"] == "8")
        self.assertEqual(marie["complete_name"], f"{garage['name']}, {marie['name']}")
        self.assertEqual(marie["commercial_company_name"], garage["name"])
        self.assertEqual(next(p for p in d["res_partner"] if p["id"] == "10")["complete_name"], garage["name"] + ", Adresse de facturation")

    def test_null_empty_and_special_characters_stay(self):
        d = self.result()
        by = {p["id"]: p for p in d["res_partner"]}
        self.assertIsNone(by["10"]["name"])
        self.assertEqual((by["11"]["phone"], by["11"]["comment"]), ("", ""))
        self.assertEqual(by["9"]["comment"], "tab\there\\back\nline")
        self.assertEqual(by["7"]["partner_latitude"], "0")                 # NOT NULL: never emptied to NULL
        self.assertIsNone(by["7"]["street"])
        self.assertEqual(by["7"]["city"], "Montréal")
        self.assertRegex(by["9"]["email"], r"^contact\d+@example\.com$")   # invalid address: replaced whole
        self.assertEqual(d["mail_template"][0]["email_from"], "{{ object.email_from or user.email }}")

    def test_json_stays_valid(self):
        d = self.result()
        value = json.loads(d["event_registration"][0]["properties"])
        self.assertEqual(value["n"], 1.5)
        self.assertRegex(value["note"], r'^avec\ncontact\d+@example\.com\n.+ "ami"$')
        json.loads(d["mail_template"][0]["body_html"])

    def test_unique_columns_stay_unique(self):
        d = self.result()
        for table, column in (("res_users", "login"), ("mail_blacklist", "email"), ("phone_blacklist", "number")):
            values = [r[column] for r in d[table]]
            self.assertEqual(len(values), len(set(values)), values)

    def test_accounts(self):
        d = self.result()
        by = {u["id"]: u for u in d["res_users"]}
        self.assertEqual((by["1"]["login"], by["3"]["login"], by["2"]["login"]), ("__system__", "public", "admin"))
        self.assertEqual(by["2"]["password"], "$pbkdf2$ADMIN")
        self.assertEqual([by[i]["password"] for i in ("4", "5", "6")], [None] * 3)
        self.assertEqual(d["res_users_apikeys"], [])
        self.assertEqual([p["key"] for p in d["ir_config_parameter"]], ["database.secret", "web.base.url", "x.api_key"])
        self.assertEqual((d["ir_mail_server"][0]["active"], d["ir_mail_server"][0]["smtp_pass"]), ("f", None))
        self.assertIn("present password: admin", self.out)

    def test_company_and_robot_keep_their_name(self):
        by = {p["id"]: p for p in self.result()["res_partner"]}
        self.assertEqual((by["1"]["name"], by["2"]["name"], by["2"]["email"]), ("Rencontres Linux", "OdooBot", "odoobot@example.com"))
        self.assertEqual(by["1"]["email"], "contact7@example.com")          # address of a person given to the organization
        self.assertEqual(by["1"]["street"], "1 rue du Port")

    def test_keep_users(self):
        d = self.result("--keep-users", "martin@linux.org")
        user = next(u for u in d["res_users"] if u["id"] == "4")
        self.assertEqual((user["login"], user["password"], user["totp_secret"]), ("martin@linux.org", "$pbkdf2$MARTIN", "TOTPMARTIN"))
        self.assertEqual(next(p for p in d["res_partner"] if p["id"] == "11")["name"], "Martin")
        self.assertIn("admin, martin@linux.org", self.out)

    def test_kept_user_with_a_company(self):
        """The contact of a kept user belongs to a company that is another contact: that one is anonymized everywhere (found by a run on 5000 contacts)."""
        d = self.result("--keep-users", "marie.tremblay@poste.example.net")
        by = {p["id"]: p for p in d["res_partner"]}
        self.assertEqual((by["7"]["name"], by["7"]["email"], by["7"]["street"], by["7"]["phone"]), ("Marie Tremblay", "Marie.Tremblay@poste.example.net", "12 rue Secrète", "514 987-6543"))
        self.assertEqual(by["7"]["complete_name"], by["8"]["name"] + ", Marie Tremblay")
        self.assertNotIn("O'Neil", by["7"]["comment"])
        self.assertNotIn("Untel", self.sql)
        self.assertEqual(next(u for u in d["res_users"] if u["id"] == "2")["login"], "marie.tremblay@poste.example.net")

    def test_filestore(self):
        d = self.result()
        photo, page, cv = d["ir_attachment"]
        self.assertNotEqual(photo["store_fname"], f"{PNG[:2]}/{PNG}")
        self.assertEqual(page["store_fname"], f"{LOGO[:2]}/{LOGO}")
        self.assertEqual((cv["db_datas"], cv["index_content"]), (None, None))
        for a in d["ir_attachment"]:
            content = self.zip.read("filestore/" + a["store_fname"])
            self.assertEqual(hashlib.sha1(content).hexdigest(), a["checksum"])
            self.assertEqual(len(content), int(a["file_size"]))
        self.assertEqual(len([n for n in self.zip.namelist() if n.startswith("filestore/")]), 3)

    def test_lines_refused_by_another_server_are_removed(self):
        self.result()
        for text in ("GRANT", "REVOKE", "OWNER TO", "transaction_timeout", "\\restrict", "\\unrestrict", "COMMENT ON EXTENSION", "CREATE SCHEMA public", "pg_stat_statements"):
            self.assertNotIn(text, self.sql)
        self.assertEqual(json.loads(self.zip.read("manifest.json"))["db_name"], "prod_anonymized")

    def test_clear_messages_addresses_and_columns(self):
        d = self.result("--clear-messages", "--keep-addresses", "--columns", "website_page.x_contact:clear,website_page.pin:keep")
        self.assertIsNone(d["mail_message"][0]["body"])
        self.assertEqual(next(p for p in d["res_partner"] if p["id"] == "7")["street"], "12 rue Secrète")
        self.assertEqual(d["website_page"][0], {"id": "1", "x_contact": None, "pin": "1"})

    def test_length_limit(self):
        tables = dict(TABLES, website_page=("id integer NOT NULL, x_contact character varying(12), pin character varying", [(1, "luc@v.org", "1")]))
        d = self.result("--columns", "website_page.x_contact:email", text=dump(tables))
        self.assertEqual(len(d["website_page"][0]["x_contact"]), 12)


class Refusals(Base):
    def test_messages(self):
        text, middle = dump(), dump().index("COPY public.mail_blacklist")
        for sql, expected in (("CREATE TABLE public.x (\n);\n", "not the dump of an Odoo database"), (text[:middle + 75], "cut in the middle of a table"),
                              (text[:middle], "end mark of pg_dump is missing"), (text + "INSERT INTO public.x VALUES (1);\n", "without --inserts")):
            with self.subTest(expected):
                r = self.run_it("--input", self.archive(sql))
                self.assertEqual(r.returncode, 1, r.stdout)
                self.assertIn(expected, r.stdout)
        self.assertIn("not readable", self.run_it("--input", "/nonexistent.zip").stdout)
        path = self.archive()
        self.assertIn("no user has this login: nobody", self.run_it("--input", path, "--keep-users", "nobody").stdout)
        self.assertIn("not in this database: res_partner.x_no", self.run_it("--input", path, "--columns", "res_partner.x_no:clear").stdout)
        self.assertIn("is not TABLE.COLUMN:KIND", self.run_it("--input", path, "--columns", "res_partner.x_no:erase").stdout)
        self.assertEqual(os.listdir(os.path.join(self.d, "out")), [])          # no partial file left

    def test_dry_run_writes_nothing(self):
        r = self.run_it("--input", self.archive(), "--dry-run")
        self.assertEqual(r.returncode, 0, r.stdout)
        self.assertIn("8 contacts", r.stdout)
        self.assertEqual(os.listdir(os.path.join(self.d, "out")), [])

    def test_a_value_left_refuses_the_archive(self):
        """The control reads the archive again: a rule that forgets a column is seen, the archive is not delivered."""
        spec = importlib.util.spec_from_file_location("db_anonymize", PROG)
        m = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(m)
        a = m.Anonymizer()
        a.learn(io.StringIO(dump()))
        self.assertEqual(set(a.residues(io.StringIO(dump()))) & {"res_partner.email", "mail_message.body", "phone_blacklist.number"},
                         {"res_partner.email", "mail_message.body", "phone_blacklist.number"})
        out = io.StringIO()
        a.rewrite(io.StringIO(dump()), out.write)
        self.assertEqual(a.residues(io.StringIO(out.getvalue())), {})

    def test_other_formats(self):
        import tarfile
        path = os.path.join(self.d, "prod.tar.xz")
        with tarfile.open(path, "w:xz") as tar:
            for name, content in (("dump.sql", dump().encode()), (f"filestore/{LOGO[:2]}/{LOGO}", b"image of the website")):
                info = tarfile.TarInfo(name)
                info.size = len(content)
                tar.addfile(info, io.BytesIO(content))
        r = self.run_it("--input", path, "--no-import-test")
        self.assertEqual(r.returncode, 0, r.stdout)
        plain = os.path.join(self.d, "plain.sql")
        with open(plain, "w", encoding="utf-8") as f:
            f.write(dump())
        r = self.run_it("--input", plain, "--no-import-test")
        self.assertEqual(r.returncode, 0, r.stdout)
        self.assertIn("no filestore in the source", r.stdout)


BIN = next(iter(sorted(glob.glob("/usr/lib/postgresql/*/bin/initdb"), key=lambda p: -int(p.split("/")[4]))), "")


@unittest.skipUnless(BIN and os.geteuid() == 0 and any(u.pw_name == "postgres" for u in pwd.getpwall()), "initdb, root and the postgres account are required")
class RealImport(Base):
    """A private cluster, on a socket of the temporary folder, without any network port."""
    def setUp(self):
        super().setUp()
        self.pg = tempfile.mkdtemp(prefix="test-rlq-pg-", dir="/tmp")
        self.addCleanup(shutil.rmtree, self.pg, True)
        shutil.chown(self.pg, "postgres")
        folder = os.path.dirname(BIN)
        su = ["runuser", "-u", "postgres", "--"]
        subprocess.run(su + [BIN, "-D", self.pg + "/data", "-A", "trust", "-E", "UTF8", "--locale=C.UTF-8", "-N"], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, cwd="/")
        control = su + [folder + "/pg_ctl", "-D", self.pg + "/data", "-w"]
        self.addCleanup(subprocess.run, control + ["-m", "immediate", "stop"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, cwd="/")
        subprocess.run(control + ["-l", self.pg + "/log", "-o", f"-k {self.pg} -c listen_addresses='' -c fsync=off", "start"], check=True, stdout=subprocess.DEVNULL, cwd="/")
        self.env.update(PGHOST=self.pg, PATH=folder + ":" + self.env["PATH"])

    def psql(self, database, sql):
        return subprocess.run(["runuser", "-u", "postgres", "--", "psql", "-X", "-At", "-v", "ON_ERROR_STOP=1", "-d", database, "-c", sql], env=self.env, stdout=subprocess.PIPE,
                              stderr=subprocess.STDOUT, universal_newlines=True, cwd="/")

    def test_archive_and_live_database(self):
        r = self.run_it("--input", self.archive())
        self.assertEqual(r.returncode, 0, r.stdout)
        self.assertIn("import without any error", r.stdout)
        self.assertEqual(self.psql("postgres", "SELECT count(*) FROM pg_database WHERE datname LIKE 'anonymize%'").stdout.strip(), "0")
        self.assertEqual(self.psql("postgres", "SELECT count(*) FROM pg_roles WHERE rolname LIKE 'anonymize%'").stdout.strip(), "0")
        # The result becomes a live database: the program reads it with pg_dump
        self.psql("postgres", "CREATE DATABASE prod")
        archive = glob.glob(os.path.join(self.d, "out", "*.zip"))[0]
        with zipfile.ZipFile(archive) as z:
            p = subprocess.run(["runuser", "-u", "postgres", "--", "psql", "-X", "-q", "-o", "/dev/null", "-v", "ON_ERROR_STOP=1", "-d", "prod"], input=z.read("dump.sql"), env=self.env, stdout=subprocess.PIPE,
                               stderr=subprocess.STDOUT, cwd="/")
        self.assertEqual((p.returncode, p.stdout), (0, b""))
        before = self.psql("prod", "SELECT * FROM res_partner ORDER BY id").stdout
        r = self.run_it("--dest", os.path.join(self.d, "live"))              # no --db: the only Odoo database of the server
        self.assertEqual(r.returncode, 0, r.stdout)
        self.assertIn("Reading the database prod", r.stdout)
        self.assertIn("import without any error", r.stdout)
        self.assertEqual(self.psql("prod", "SELECT * FROM res_partner ORDER BY id").stdout, before)

    def test_an_import_error_refuses_the_archive(self):
        broken = dump().replace("\\unrestrict", "ALTER TABLE public.res_partner ADD CONSTRAINT x CHECK (id < 5);\n\\unrestrict")
        r = self.run_it("--input", self.archive(broken))
        self.assertEqual(r.returncode, 1, r.stdout)
        self.assertIn("the import fails, no archive kept", r.stdout)
        self.assertEqual(os.listdir(os.path.join(self.d, "out")), [])


if __name__ == "__main__":
    unittest.main()
