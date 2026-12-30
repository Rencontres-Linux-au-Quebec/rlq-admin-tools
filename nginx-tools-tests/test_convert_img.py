#!/usr/bin/env python3
# ========================================================================================================================
# Copyright (C) 2026 Services-Conseils Linux
# Copyright (C) 2026 Rencontres Linux au Quebec contributors
# Licence: GNU Affero General Public License, version 3 or later - https://www.gnu.org/licenses/agpl-3.0.html
# ========================================================================================================================
"""convert-img.sh: conversion of the .heic pictures. ImageMagick is simulated ("magick"): it writes its arguments, or a JPEG file
whose EXIF block has no signature (bug of ImageMagick 6), according to the content of the source."""
ENVIRONNEMENT = "commun"
import os
import re
import shutil
import subprocess
import tempfile
import unittest

from helpers import script_path

HEIC = b"\0\0\0\x18ftypheic picture"
TIFF = b"MM\0*\0\0\0\x08\0\0\0\0\0\0"
JFIF = b"\xff\xd8\xff\xe0\0\x10JFIF\0\1\1\0\0\0\0\0\0\0"
FAKE = """#!/bin/bash
if [ "$1" = -list ]; then echo "     HEIC* HEIC      r--   Apple High efficiency Image Format"; exit 0; fi
content="$(tr -d '\\0')"
case "$content" in
    *codec*) echo "magick: Unsupported feature: Unsupported codec" >&2; exit 1 ;;
    *empty*) exit 0 ;;
    *damaged*) echo "magick: insufficient image data in file" >&2; exit 1 ;;
    *exif*) cat "$FAKE_JPEG" ;;
    *) echo "$*" ;;
esac
"""


class ConvertImg(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp(prefix="test-rlq-")
        self.addCleanup(shutil.rmtree, self.d, True)
        self.photos = os.path.join(self.d, "photos")
        self.etc = os.path.join(self.d, "etc")
        for folder in ("bin", "home", "etc", "photos/sub"):
            os.makedirs(os.path.join(self.d, folder))
        fake = os.path.join(self.d, "bin", "magick")
        self.write(fake, FAKE.encode())
        os.chmod(fake, 0o755)
        jpeg = os.path.join(self.d, "fake.jpg")
        self.write(jpeg, JFIF + b"\xff\xe1\0\x10" + TIFF + b"\xff\xdb END")
        self.env = {k: v for k, v in os.environ.items() if not k.startswith("NGINX_TOOLS_CONFIG") and k not in ("LANGUAGE", "LC_ALL", "LC_MESSAGES")}
        self.env.update(PATH=os.path.join(self.d, "bin") + ":" + os.environ["PATH"], HOME=os.path.join(self.d, "home"), FAKE_JPEG=jpeg, LANG="en_US.UTF-8",
                        NGINX_TOOLS_ETC_DEFAULT=self.etc, NGINX_TOOLS_INSTALL="no", NGINX_TOOLS_CONFIG_CREER="0", NO_COLOR="1")

    def write(self, path, content):
        with open(path, "wb") as f:
            f.write(content)

    def photo(self, name, content=HEIC):
        self.write(os.path.join(self.photos, name), content)

    def read(self, name):
        with open(os.path.join(self.photos, name), "rb") as f:
            return f.read()

    def run_program(self, *args, code=0, **env):
        r = subprocess.run(["bash", script_path("convert-img.sh"), *args], capture_output=True, text=True, env=dict(self.env, **env), cwd=self.photos, timeout=60,
                           stdin=subprocess.DEVNULL, check=False)
        self.assertEqual(r.returncode, code, r.stdout + r.stderr)
        self.assertEqual([f for _, _, files in os.walk(self.d) for f in files if f.startswith(".convert-img.") and f != ".convert-img.conf"], [], "temporary file left")
        return r.stdout + r.stderr

    def test_recursive_default_quality_and_originals_kept(self):
        self.photo("a.heic")
        self.photo("sub/B.HEIC")
        os.utime(os.path.join(self.photos, "a.heic"), (1000000000, 1000000000))
        out = self.run_program()
        self.assertIn("2 converted, 0 skipped, 0 errors", out)
        self.assertEqual(self.read("a.jpg"), b"heic:- -orient TopLeft -quality 95 -sampling-factor 4:4:4 jpeg:-\n")
        self.assertTrue(os.path.isfile(os.path.join(self.photos, "sub", "B.jpg")))
        self.assertEqual(self.read("a.heic"), HEIC)
        self.assertEqual(int(os.path.getmtime(os.path.join(self.photos, "a.jpg"))), 1000000000)

    def test_difficult_names_and_two_sources_for_one_image(self):
        names = ["-dash.heic", "b [1] %d *.heic", "new\nline.heic", "twin.HEIC", "twin.heic"]
        for name in names:
            self.photo(name)
        self.assertIn("5 converted", self.run_program())
        images = sorted(f for f in os.listdir(self.photos) if f.endswith(".jpg"))
        self.assertEqual(images, sorted(["-dash.jpg", "b [1] %d *.jpg", "new\nline.jpg", "twin.jpg", "twin.heic.jpg"]))

    def test_existing_image_skipped_unless_force(self):
        self.photo("a.heic")
        self.photo("a.jpg", b"mine")
        self.assertIn("1 skipped", self.run_program())
        self.assertEqual(self.read("a.jpg"), b"mine")
        self.run_program("--force")
        self.assertNotEqual(self.read("a.jpg"), b"mine")

    def test_dry_run_writes_nothing(self):
        self.photo("a.heic")
        self.assertIn("1 to convert", self.run_program("--dry-run", "--output-dir", os.path.join(self.d, "out")))
        self.assertEqual(sorted(os.listdir(self.photos)), ["a.heic", "sub"])
        self.assertFalse(os.path.exists(os.path.join(self.d, "out")))

    def test_output_folder_keeps_the_tree(self):
        self.photo("sub/a.heic")
        self.run_program("--format", "png", "--output-dir", os.path.join(self.d, "out"), self.photos)
        self.assertTrue(os.path.isfile(os.path.join(self.d, "out", "sub", "a.png")))

    def test_signature_of_the_exif_block_is_put_back(self):
        self.photo("a.heic", HEIC + b" exif")
        self.run_program()
        self.assertEqual(self.read("a.jpg"), JFIF + b"\xff\xe1\0\x16Exif\0\0" + TIFF + b"\xff\xdb END")

    def test_jpeg_named_heic_is_copied(self):
        content = JFIF + b"\xff\xdb content"
        self.photo("a.heic", content)
        self.run_program()
        self.assertEqual(self.read("a.jpg"), content)

    def test_errors_leave_no_image(self):
        self.photo("a.heic", HEIC + b" codec")
        self.photo("b.heic", HEIC + b" empty")
        self.photo("c.heic")
        out = self.run_program(code=1)
        self.assertIn("1 converted, 0 skipped, 2 errors", out)
        self.assertIn("libheif-plugin-libde265", out)
        self.assertEqual(sorted(f for f in os.listdir(self.photos) if f.endswith(".jpg")), ["c.jpg"])
        self.run_program(os.path.join(self.d, "absent"), code=1)

    def test_configuration_then_command_line(self):
        self.photo("a.heic")
        self.write(os.path.join(self.etc, "convert-img.conf"), b"QUALITY=80\nFORMAT=png\n")
        self.write(os.path.join(self.d, "home", ".convert-img.conf"), b"FORMAT=jpg\n")
        out = self.run_program()
        self.assertIn(f"Configuration read: {self.etc}/convert-img.conf, then {self.d}/home/.convert-img.conf", out)
        self.assertIn(b"-quality 80 ", self.read("a.jpg"))
        self.run_program("--force", "--quality=70")
        self.assertIn(b"-quality 70 ", self.read("a.jpg"))

    def test_configuration_file_created_in_etc_default(self):
        self.run_program("--dry-run", NGINX_TOOLS_CONFIG_CREER="1")
        with open(os.path.join(self.etc, "convert-img.conf"), encoding="utf-8") as f:
            self.assertRegex(f.read(), r"(?m)^#QUALITY=95$")

    def test_wrong_values_refused(self):
        for args in (("--quality", "0"), ("--quality", "101"), ("--format", "gif"), ("--jobs", "x"), ("--quality",), ("--unknown",)):
            with self.subTest(args=args):
                self.assertRegex(self.run_program(*args, code=2), re.compile("ERROR:"))

    FRENCH = re.compile(r"[éèêàçùîô]|\b(?:le|la|les|des|une|dans|pour|attendu|parmi|erreurs?|lue)\b", re.IGNORECASE)
    ENGLISH = re.compile(r"\b(?:the|of|with|expected|errors?|read|missing|picture|must|one)\b", re.IGNORECASE)

    def messages(self, *args, code=0, **env):
        """Output without the text that is the same in both languages: name of the program, paths, tags, settings, options."""
        text = self.run_program(*args, code=code, **env)
        return re.sub(r"--[\w-]+|" + re.escape(self.d) + r"\S*|" + re.escape(script_path("")) + r"\S*", "", text)

    def test_every_message_in_french_and_in_english(self):
        """2026-12-30: each run gives one language only, also for the messages of the shared components (menu, report, configuration, theme)."""
        self.photo("a.heic")
        self.photo("b.heic", HEIC + b" codec")
        self.photo("c.heic", HEIC + b" damaged")
        bad = os.path.join(self.d, "bad.conf")
        self.write(bad, b"QUALITY=abc\nFORCE=maybe\nTHEME=9\n")
        runs = ((("--help",), 0), (("--dry-run",), 0), (("--force",), 1), (("--dry-run", "-c", bad), 0), (("--dry-run", "--report-err"), 0), (("--menu",), 1),
                (("--theme", "9"), 2), (("--quality", "0"), 2), (("--format", "gif"), 2), (("--jobs", "x"), 2), (("--unknown",), 2), (("-c", "/absent.conf"), 2),
                (("absent.heic",), 1), (("--quality",), 2))
        for args, code in runs:
            for language, wrong in (("en", self.FRENCH), ("fr", self.ENGLISH)):
                with self.subTest(args=args, language=language):
                    text = self.messages("--lang", language, *args, code=code, LANG="fr_CA.UTF-8" if language == "en" else "en_US.UTF-8")
                    self.assertEqual([x for x in text.splitlines() if wrong.search(x)], [])

    def test_language_of_the_environment(self):
        for locale, expected in (("fr_CA.UTF-8", "Bilan"), ("en_CA.UTF-8", "Summary"), ("de_DE.UTF-8", "Summary"), ("", "Bilan")):
            with self.subTest(locale=locale):
                self.assertIn(expected, self.run_program("--dry-run", LANG=locale))


if __name__ == "__main__":
    unittest.main()
