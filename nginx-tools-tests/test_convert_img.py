#!/usr/bin/env python3
# ========================================================================================================================
# Copyright (C) 2026 Services-Conseils Linux
# Copyright (C) 2026 Rencontres Linux au Quebec contributors
# Licence: GNU Affero General Public License, version 3 or later - https://www.gnu.org/licenses/agpl-3.0.html
# ========================================================================================================================
"""convert-img.sh: conversion, size and name of images. ImageMagick is simulated ("magick"): it writes its arguments, or a JPEG file
whose EXIF block has no signature (bug of ImageMagick 6), according to the content of the source."""
ENVIRONNEMENT = "commun"
import os
import re
import shutil
import struct
import subprocess
import tempfile
import unittest
import zlib

from helpers import script_path

HEIC = b"\0\0\0\x18ftypheic picture"
TIFF = b"MM\0*\0\0\0\x08\0\0\0\0\0\0"
JFIF = b"\xff\xd8\xff\xe0\0\x10JFIF\0\1\1\0\0\0\0\0\0\0"
FAKE = """#!/bin/bash
if [ "$1" = -list ]; then echo "     HEIC* HEIC      r--   Apple High efficiency Image Format"; echo "     WEBP* WEBP      rw+   WebP Image Format"; exit 0; fi
if [ "$1" = -ping ]; then echo "640x480"; exit 0; fi
case "$*" in *"%w %h"*) echo "640 480"; exit 0 ;; esac
case "$*" in *rgb:-) if [ "$FAKE_SIDES" = plain ]; then head -c 12288 /dev/zero; else seq 1 9999 | head -c 12288; fi; exit 0 ;; esac
case "$*" in */tile?.png|*/cut.miff|*/raw.miff) for a in "$@"; do last="$a"; done; echo "$*" > "$last"; exit 0 ;; esac
case "$*" in *-append*) for a in "$@"; do last="$a"; done; { echo "$*"; cat "$2" "$3" "$7" "$8"; } > "$last"; exit 0 ;; esac
content="$(tr -d '\\0')"
case "$content" in
    *codec*) echo "magick: Unsupported feature: Unsupported codec" >&2; exit 1 ;;
    *huge*) echo "convert-im6.q16: cache resources exhausted" >&2; exit 1 ;;
    *empty*) exit 0 ;;
    *damaged*) echo "magick: insufficient image data in file" >&2; exit 1 ;;
    *heavy*)          # weight in proportion of the quality and of the size: 1000 bytes for each quality point at 100%
        quality=100; scale=100; previous=""
        for a in "$@"; do
            [ "$previous" = -quality ] && quality="$a"
            [ "$previous" = -resize ] && case "$a" in *%) scale="${a%\\%}" ;; esac
            previous="$a"
        done
        head -c $((quality * scale * scale / 10)) /dev/zero | tr '\\0' x ;;
    *exif*) cat "$FAKE_JPEG" ;;
    *) echo "$*" ;;
esac
"""


def dng(path, w=320, h=200, neutral=(0.5, 1.0, 0.6), orientation=1, date=b"2026:06:02 19:27:28\0"):
    """Uncompressed 16-bit RGGB DNG: a grey scene seen by a sensor whose answer to white is `neutral`; the top left quarter is darker."""
    px = bytearray()
    for y in range(h):
        for x in range(w):
            c = 0 if (y % 2 == 0 and x % 2 == 0) else 2 if (y % 2 and x % 2) else 1
            px += struct.pack("<H", int((12000 if (x < w // 2 and y < h // 2) else 30000) * neutral[c]))

    def ifd(entries, base):
        n, extra = len(entries), b""
        out, at = struct.pack("<H", n), base + 2 + 12 * n + 4
        for tag, typ, count, data in sorted(entries):
            if len(data) <= 4:
                out += struct.pack("<HHI", tag, typ, count) + data.ljust(4, b"\0")
            else:
                out += struct.pack("<HHII", tag, typ, count, at + len(extra))
                extra += data + (b"\0" if len(data) % 2 else b"")
        return out + struct.pack("<I", 0) + extra

    def short(*v):
        return struct.pack("<%dH" % len(v), *v)

    def long(*v):
        return struct.pack("<%dI" % len(v), *v)

    def ratio(*v):
        return b"".join(struct.pack("<ii", int(round(x * 10000)), 10000) for x in v)

    def main(e, s):
        return [(254, 4, 1, long(0)), (256, 4, 1, long(w)), (257, 4, 1, long(h)), (258, 3, 1, short(16)), (259, 3, 1, short(1)), (262, 3, 1, short(32803)), (271, 2, 6, b"Canon\0"),
                (272, 2, 13, b"Canon EOS R6\0"), (273, 4, 1, long(s)), (274, 3, 1, short(orientation)), (277, 3, 1, short(1)), (278, 4, 1, long(h)), (279, 4, 1, long(len(px))),
                (306, 2, 20, date), (33421, 3, 2, short(2, 2)), (33422, 1, 4, bytes([0, 1, 1, 2])), (34665, 4, 1, long(e)), (50706, 1, 4, bytes([1, 4, 0, 0])),
                (50708, 2, 13, b"Canon EOS R6\0"), (50717, 4, 1, long(40000)), (50721, 10, 9, ratio(3.2404, -1.5371, -.4985, -.9692, 1.8760, .0415, .0556, -.2040, 1.0572)),
                (50728, 5, 3, ratio(*neutral)), (50778, 3, 1, short(21))]

    exif = [(0x9003, 2, 20, date), (0x829A, 5, 1, struct.pack("<II", 1, 250)), (0x8827, 3, 1, short(400))]
    e = 8 + len(ifd(main(0, 0), 8))
    s = e + len(ifd(exif, e))
    with open(path, "wb") as f:
        f.write(b"II*\0" + long(8) + ifd(main(e, s), 8) + ifd(exif, e) + bytes(px))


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
        self.graphicsmagick("exit 1")             # there, but it can do nothing: the one of the computer is never used
        jpeg = os.path.join(self.d, "fake.jpg")
        self.write(jpeg, JFIF + b"\xff\xe1\0\x10" + TIFF + b"\xff\xdb END")
        self.env = {k: v for k, v in os.environ.items() if not k.startswith("NGINX_TOOLS_CONFIG") and k not in ("LANGUAGE", "LC_ALL", "LC_MESSAGES")}
        self.env.update(PATH=os.path.join(self.d, "bin") + ":" + os.environ["PATH"], HOME=os.path.join(self.d, "home"), FAKE_JPEG=jpeg, LANG="en_US.UTF-8",
                        NGINX_TOOLS_ETC_DEFAULT=self.etc, NGINX_TOOLS_INSTALL="no", NGINX_TOOLS_CONFIG_CREER="0", NO_COLOR="1")

    def write(self, path, content):
        with open(path, "wb") as f:
            f.write(content)

    def graphicsmagick(self, script):
        path = os.path.join(self.d, "bin", "gm")
        self.write(path, b"#!/bin/bash\n" + script.encode() + b"\n")
        os.chmod(path, 0o755)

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
        self.assertEqual(self.read("a.jpg"), b"heic:- -orient TopLeft -background white -alpha remove -alpha off -quality 95 -sampling-factor 4:4:4 jpeg:-\n")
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
        self.assertIn("1 to do", self.run_program("--dry-run", "--output-dir", os.path.join(self.d, "out")))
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

    PNG = b"\x89PNG\r\n\x1a\n picture"
    TAKEN = "2026:06:02 19:27:28"

    def dated(self, start=JFIF + b"\xff\xe1\0\x50Exif\0\0", order=">", taken=TAKEN):
        """A picture whose EXIF block has the date of the shot, after a start that depends on the format."""
        head = (b"MM\0*" if order == ">" else b"II*\0") + struct.pack(order + "I", 8)
        first = struct.pack(order + "HHHIII", 1, 0x8769, 4, 1, 26, 0)
        detail = struct.pack(order + "HHHIII", 1, 0x9003, 2, 20, 44, 0)
        return start + head + first + detail + taken.encode() + b"\0"

    def names(self):
        return sorted(f for f in os.listdir(self.photos) if f != "sub")

    def test_png_to_webp(self):
        self.photo("a.png", self.PNG)
        self.photo("b.heic")
        self.run_program("--from", "png", "--format", "webp")
        self.assertEqual(self.names(), ["a.png", "a.webp", "b.heic"])
        self.assertEqual(self.read("a.webp"), b"png:- -auto-orient -quality 95 webp:-\n")

    def test_only_heic_by_default_in_a_folder(self):
        self.photo("a.png", self.PNG)
        self.assertIn("no image of type heic", self.run_program("--format", "webp"))
        self.assertEqual(self.names(), ["a.png"])
        self.run_program("--format", "webp", "a.png")
        self.assertEqual(self.names(), ["a.png", "a.webp"])

    def test_source_and_target(self):
        self.photo("a.png", self.PNG)
        self.run_program("--resize", "1200x627", "a.png", "a.1200x627.png")
        self.assertEqual(self.read("a.1200x627.png"), b"png:- -auto-orient -resize 1200x627! png:-\n")
        self.run_program("a.png", "other.webp")
        self.assertEqual(self.names(), ["a.1200x627.png", "a.png", "other.webp"])
        self.assertIn("0 converted, 1 skipped", self.run_program("--resize", "1200x627", "a.png", "a.1200x627.png"))

    def test_size_in_the_name_and_second_run(self):
        self.photo("a.png", self.PNG)
        self.photo("b.heic")
        for size in ("1200x", "x627", "50%", "1200X627"):
            self.run_program("--resize", size)
        expected = ["a.1200x.png", "a.1200x627.png", "a.50%.png", "a.png", "a.x627.png", "b.1200x.jpg", "b.1200x627.jpg", "b.50%.jpg", "b.heic", "b.x627.jpg"]
        self.assertEqual(self.names(), expected)
        self.run_program("--resize", "50%")
        self.assertEqual(self.names(), expected)
        self.assertEqual(self.read("a.png"), self.PNG)

    def test_command_of_graphicsmagick(self):
        self.photo("a.png", self.PNG)
        command = ("a.png", "-resize", "3840x2160^", "-gravity", "center", "-extent", "3840x2160", "-quality", "91", "a.2160p.webp")
        self.run_program(*command)
        self.assertEqual(self.read("a.2160p.webp"), b"png:- -auto-orient -resize 3840x2160^ -gravity center -extent 3840x2160 +repage -quality 91 webp:-\n")
        self.assertIn("a.2160p.webp: already exists", self.run_program(*command))
        self.assertEqual(self.names(), ["a.2160p.webp", "a.png"])

    def test_options_of_imagemagick_and_names(self):
        self.photo("a.png", self.PNG)
        for args, name in ((("-resize", "3840x2160^", "-extent", "1920x1080"), "a.1920x1080.png"), (("-resize", "800x>"), "a.800x.png"),
                           (("-rotate", "90", "-strip"), "a.edited.png"), (("--suffix", "2160p", "-resize", "x2160"), "a.2160p.png"),
                           (("-rotate", "90", "--format", "jpg"), "a.jpg"), (("--resize", "x627", "--max-mb", "5"), "a.x627.5mb.png")):
            with self.subTest(args=args):
                before = set(self.names())
                self.run_program(*args, "a.png")
                self.assertEqual(set(self.names()) - before, {name})
        names = self.names()
        self.run_program("--suffix", "2160p", "-resize", "x2160", "--from", "png")
        self.assertEqual(self.names(), names)

    def four(self):
        for name in ("1.png", "2.png", "3.png", "4.heic"):
            self.photo(name, (HEIC if name.endswith("heic") else self.PNG) + name.encode())
        return ("1.png", "2.png", "3.png", "4.heic")

    def rembg(self, script='echo "$*" >> "$REMBG_LOG"; echo mask > "${@: -1}"'):
        path = os.path.join(self.d, "bin", "rembg")
        self.write(path, b"#!/bin/bash\n" + script.encode() + b"\n")
        os.chmod(path, 0o755)
        self.env["REMBG_LOG"] = os.path.join(self.d, "rembg.log")

    def test_plain_background(self):
        self.photo("a.jpg", JFIF)
        out = self.run_program("--remove-background", "-v", "a.jpg", FAKE_SIDES="plain")
        self.assertIn("a.nobg.png (background removed: color)", out)
        self.assertRegex(out, r"-bordercolor #000000 -border 1x1 -fuzz 10% -fill none -draw (matte|alpha) 0,0 floodfill -shave 1x1")
        self.assertEqual(self.names(), ["a.jpg", "a.nobg.png"])
        self.assertEqual(self.read("a.jpg"), JFIF)
        self.run_program("--remove-background", FAKE_SIDES="plain")
        self.assertEqual(self.names(), ["a.jpg", "a.nobg.png"])

    def test_background_of_a_photo(self):
        self.rembg()
        self.photo("a.heic")
        out = self.run_program("--remove-background", "--bg-model", "silueta", "-v")
        self.assertIn("a.nobg.png (background removed: ai)", out)
        self.assertIn("-resize 640x480! ) -alpha off -compose CopyOpacity -composite", out)
        with open(self.env["REMBG_LOG"], encoding="utf-8") as f:
            self.assertRegex(f.read(), r"^i -m silueta -om \S+/small\.png \S+/mask\.png\n$")
        self.run_program("--remove-background", "--format", "jpg", "-background", "#204080", "--resize", "50x")
        self.assertIn(b"-background #204080 -alpha remove", self.read("a.nobg.50x.jpg"))
        self.assertEqual(self.names(), ["a.heic", "a.nobg.50x.jpg", "a.nobg.png"])

    def test_background_failures(self):
        self.photo("a.jpg", JFIF)
        self.rembg("echo broken >&2; exit 1")
        self.assertIn("rembg failed", self.run_program("--remove-background", code=1))
        os.remove(os.path.join(self.d, "bin", "rembg"))
        if not shutil.which("rembg"):
            out = self.run_program("--remove-background", code=1)
            self.assertIn("the background is not plain", out)
            self.assertIn('pipx install "rembg[cpu,cli]"', out)
            self.assertIn("rembg is missing", self.run_program("--remove-background", "--bg-method", "ai", code=2))
        self.assertEqual(self.names(), ["a.jpg"])
        for args in (("--bg-model", "withoutbg"), ("--bg-method", "x"), ("--remove-background", "--combine", "x.png", "1", "2", "3", "4"), ("--rename", "--remove-background")):
            with self.subTest(args=args):
                self.run_program(*args, code=2)

    def test_combine(self):
        four = self.four()
        out = self.run_program("--combine", "all.png", "--resize", "1201x627", "-v", *four)
        self.assertIn("-crop 1201x627+0+0", out)
        self.assertEqual(out.count("-extent 601x314"), 4)
        tiles = dict(re.findall(r"-resize 601x314 \S+ png:- < (\S+) > \S+/(\d)\.png", out))
        self.assertEqual(tiles, {"1.png": "1", "2.png": "2", "3.png": "3", "4.heic": "4"})
        self.assertRegex(out, r"\( \S+/tile1\.png \S+/tile2\.png \+append \) \( \S+/tile3\.png \S+/tile4\.png \+append \) -append")
        self.assertNotIn("-frame", out)
        self.assertEqual(self.names(), ["1.png", "2.png", "3.png", "4.heic", "all.png"])
        self.assertIn("already exists", self.run_program("--combine", "all.png", *four))

    def test_combine_with_graphicsmagick(self):
        """GraphicsMagick has no group, no +append and no shadow for one image: only simple commands, the same size, the same places."""
        self.graphicsmagick("""if [ "$1" = identify ]; then echo "480 280"; exit 0; fi
for a in "$@"; do last="$a"; done
case "$last" in *:-) ;; icc:*) exit 1 ;; *) echo made > "$last"; exit 0 ;; esac
[ "$last" = rgb:- ] && { printf '\\144\\144\\144'; exit 0; }
cat > /dev/null; echo "gm $*" """)
        four = self.four()
        out = self.run_program("--engine", "gm", "--combine", "all.png", "--effect", "3d", "--resize", "1201x627", "-v", *four)
        commands = [x for x in out.splitlines() if x.startswith("+ ")]
        self.assertEqual([x for x in commands if not x.startswith(("+ gm convert ", "+ gm composite ", "+ cat "))], [])
        self.assertNotRegex(out, r" \( | \+clone| -shadow| -layers| \+append| \+repage")
        self.assertEqual(out.count(" -frame "), 4)
        self.assertEqual(re.findall(r"composite -geometry (\S+) \S+/framed(\d)", out), [("+60+17", "1"), ("+661+17", "2"), ("+60+331", "3"), ("+661+331", "4")])
        self.assertRegex(out, r"-size 1201x627 xc:white -fill #282828 -draw rectangle 64,21 543,300 .* -blur 0x4 ")
        self.assertEqual(self.names(), ["1.png", "2.png", "3.png", "4.heic", "all.png"])
        out = self.run_program("--engine", "gm", "--combine", "all.png", "--force", "--resize", "1201x627", "-v", *four)
        self.assertNotRegex(out, "-frame|-draw|-blur")

    def test_effects(self):
        four = self.four()
        for effect, frame, shadow in (("3d", 4, 4), ("frame", 4, 0), ("shadow", 0, 4), ("none", 0, 0)):
            with self.subTest(effect=effect):
                out = self.run_program("--combine", "all.jpg", "--effect", effect, "--force", "-v", *four)
                self.assertEqual((out.count(" -frame "), out.count(" -shadow ")), (frame, shadow))

    def test_combine_refusals(self):
        four = self.four()
        self.assertIn("nope.png: not found", self.run_program("--combine", "all.png", "1.png", "2.png", "3.png", "nope.png", code=1))
        self.assertIn("would replace the original", self.run_program("--combine", "1.png", "--force", *four, code=1))
        self.assertIn("too small", self.run_program("--combine", "all.png", "--effect", "3d", "--resize", "8x8", *four, code=1))
        self.assertIn("1 to do", self.run_program("--combine", "all.png", "--dry-run", *four))
        self.photo("2.png", self.PNG + b" damaged")
        self.assertIn("2.png: unreadable", self.run_program("--combine", "all.png", *four, code=1))
        self.assertEqual(self.names(), sorted(four))

    GM = 'if [ "$1" = identify ]; then echo "480 640 6"; exit 0; fi; cat > /dev/null; echo "gm $*"'

    def test_graphicsmagick_when_imagemagick_fails(self):
        self.graphicsmagick(self.GM)
        self.photo("a.heic", HEIC + b" huge")
        self.photo("b.heic")
        out = self.run_program("-v")
        self.assertIn("a.jpg (GraphicsMagick)", out)
        self.assertRegex(out, r"(?m)b\.jpg$")
        self.assertEqual(self.read("a.jpg"), b"gm convert heic:- -orient TopLeft -quality 95 -sampling-factor 1x1 jpeg:-\n")
        self.assertTrue(self.read("b.jpg").startswith(b"heic:-"))

    def test_engine_order(self):
        self.graphicsmagick(self.GM)
        self.photo("a.png", self.PNG)
        for engine, first in (("gm", b"gm "), ("im", b"png:-"), ("graphicsmagick,imagemagick", b"gm "), ("im,gm", b"png:-"), ("auto", b"png:-")):
            with self.subTest(engine=engine):
                self.run_program("--force", "--engine", engine, "--resize", "50x40", "a.png", "a.out.jpg")
                self.assertTrue(self.read("a.out.jpg").startswith(first), self.read("a.out.jpg"))
        self.graphicsmagick("exit 1")
        self.run_program("--force", "--engine", "gm", "a.png", "a.out.jpg", code=1)
        self.assertIn("(ImageMagick)", self.run_program("--force", "--engine", "gm,im", "a.png", "a.out.jpg"))

    def test_too_large_and_no_program(self):
        self.photo("a.heic", HEIC + b" huge")
        self.assertIn("--jobs 1", self.run_program(code=1))
        self.graphicsmagick("kill -9 $$")
        self.assertIn("too large", self.run_program("--engine", "gm", code=1))
        os.remove(os.path.join(self.d, "bin", "gm"))
        if not shutil.which("gm"):
            self.assertIn("apt-get install graphicsmagick", self.run_program(code=1))
            self.assertIn("GraphicsMagick is missing", self.run_program("--engine", "gm", code=2))

    def distribution(self, name, manager):
        """Another Linux: its os-release and its package manager. Returns the environment."""
        path = os.path.join(self.d, "os-release")
        self.write(path, f"ID={name}\n".encode())
        tool = os.path.join(self.d, "bin", manager)
        self.write(tool, b"#!/bin/sh\nexit 1\n")
        os.chmod(tool, 0o755)
        return {"NGINX_TOOLS_OS_RELEASE": path}

    def test_advice_on_every_distribution(self):
        """The command shown is the one of the system, with its package names."""
        self.photo("a.heic", b"codec")
        self.photo("b.heic", b"huge")
        for name, manager, decoder, graphics in (
                ("debian", "apt-get", "sudo apt-get install libheif-plugin-libde265", "sudo apt-get install graphicsmagick"),
                ("fedora", "dnf", "rpmfusion.org/Configuration), then: sudo dnf install libheif-freeworld", "sudo dnf install GraphicsMagick"),
                ("opensuse-tumbleweed", "zypper", "sudo zypper install libheif-ffmpeg", "sudo zypper install GraphicsMagick"),
                ("arch", "pacman", "sudo pacman -S --needed libheif", "sudo pacman -S --needed graphicsmagick")):
            with self.subTest(system=name):
                system = self.distribution(name, manager)
                out = self.run_program("--engine", "imagemagick", code=1, **system)
                self.assertIn(decoder, out)
                self.assertIn(graphics, out)
                if name != "debian":
                    self.assertNotIn("apt-get", out)

    def test_new_messages_of_libheif_and_missing_format(self):
        fake = os.path.join(self.d, "bin", "magick")
        for error, expected in (("No decoding plugin installed for this compression format", "HEVC decoder missing"),
                                ("magick: no decode delegate for this image format `HEIC'", "format not read by this installation of ImageMagick")):
            with self.subTest(error=error):
                self.write(fake, b'#!/bin/bash\n[ "$1" = -list ] && exit 0\necho "' + error.replace("`", "\\`").encode() + b'" >&2\nexit 1\n')
                self.photo("a.heic")
                self.assertIn(expected, self.run_program(code=1, **self.distribution("fedora", "dnf")))
        self.assertIn("sudo dnf install ImageMagick ImageMagick-heic", self.run_program(code=1, **self.distribution("fedora", "dnf")))

    def test_formats_asked_for_on_arch_and_fedora(self):
        """ImageMagick there, but not the packages that read HEIC or WebP: they are asked for at startup."""
        self.write(os.path.join(self.d, "bin", "magick"), FAKE.replace('echo "     HEIC* HEIC      r--   Apple High efficiency Image Format"; ', "").encode())
        self.photo("a.jpg", JFIF)
        for name, manager, packages in (("arch", "pacman", "imagemagick libheif libjpeg-turbo libraw libwebp"), ("fedora", "dnf", "ImageMagick ImageMagick-heic")):
            with self.subTest(system=name):
                env = dict(self.env, NGINX_TOOLS_REQUIS_DIR=os.path.join(self.d, "state-" + name), **self.distribution(name, manager))
                for key in ("NGINX_TOOLS_INSTALL", "NGINX_TOOLS_TESTS"):
                    env.pop(key, None)
                r = subprocess.run(["bash", script_path("convert-img.sh"), "--format", "png"], capture_output=True, text=True, env=env, cwd=self.photos, timeout=60,
                                   stdin=subprocess.DEVNULL, check=False)
                self.assertIn(packages, r.stderr)
                self.assertNotIn("apt-get", r.stderr)

    def test_orientation_reset_after_graphicsmagick(self):
        block = b"MM\0*" + struct.pack(">IHHHIHHI", 8, 1, 0x0112, 3, 1, 6, 0, 0)
        right = block.replace(struct.pack(">HHIH", 0x0112, 3, 1, 6), struct.pack(">HHIH", 0x0112, 3, 1, 1))
        chunk = struct.pack(">I", len(block)) + b"eXIf%s" + b"tail"
        for start, end in ((JFIF + b"Exif\0\0", b"tail"), (b"RIFF0000WEBPEXIF0000", b"tail")):
            with self.subTest(start=start):
                self.write(os.path.join(self.d, "made"), start + block + end)
                self.graphicsmagick(f'[ "$1" = convert ] && cat "{self.d}/made"')
                self.photo("a.png", self.PNG)
                self.run_program("--force", "--engine", "gm", "a.png", "a.out.webp")
                self.assertEqual(self.read("a.out.webp"), start + right + end)
        self.write(os.path.join(self.d, "made"), self.PNG + chunk.replace(b"%s", block + struct.pack(">I", zlib.crc32(b"eXIf" + block))))
        self.run_program("--force", "--engine", "gm", "--resize", "5x", "a.png", "c.png")
        self.assertEqual(self.read("c.png"), self.PNG + chunk.replace(b"%s", right + struct.pack(">I", zlib.crc32(b"eXIf" + right))))

    def test_max_mb(self):
        self.photo("a.heic", HEIC + b" heavy")                       # 95 kB at quality 95
        self.photo("small.jpg", JFIF)
        out = self.run_program("--max-mb", "0.08")
        self.assertIn("a.0.08mb.jpg (quality 75)", out)
        self.assertIn("small.jpg: already lighter than 0.08 MB", out)
        self.assertEqual(len(self.read("a.0.08mb.jpg")), 75000)
        self.assertEqual(self.names(), ["a.0.08mb.jpg", "a.heic", "small.jpg"])
        self.run_program("--max-mb", "0.02", "--force", "a.heic")
        self.assertLessEqual(len(self.read("a.0.02mb.jpg")), 20000)
        self.photo("b.png", self.PNG + b" heavy" + b"x" * 90000)
        self.run_program("--max-mb", "0.05", "b.png")
        self.assertLessEqual(len(self.read("b.0.05mb.png")), 50000)

    def test_date_of_the_shot_in_every_format(self):
        self.photo("IMG_2111.JPG", self.dated())
        self.photo("IMG_1.HEIC", self.dated(HEIC + b"Exif\0\0"))
        self.photo("IMG_2.png", self.dated(self.PNG + b"eXIf"))
        self.photo("IMG_3.webp", self.dated(b"RIFF\0\0\0\0WEBPEXIF\x50\0\0\0", order="<"))
        self.photo("20250101_010101.done.jpg", JFIF)
        self.photo("2025-01-01 Done.jpg", JFIF)
        self.assertIn("4 to do", self.run_program("--rename", "--dry-run"))
        self.assertIn("IMG_2111.JPG", self.names())
        self.assertIn("4 renamed, 2 skipped, 0 errors", self.run_program("--rename"))
        self.assertEqual(self.names(), ["2025-01-01 Done.jpg", "20250101_010101.done.jpg", "20260602_192728.img_1.heic", "20260602_192728.img_2.png",
                                        "20260602_192728.img_2111.jpg", "20260602_192728.img_3.webp"])
        self.assertEqual(self.read("20260602_192728.img_2111.jpg"), self.dated())
        self.assertIn("0 renamed, 6 skipped", self.run_program("--rename"))

    def test_date_of_the_file_and_no_replacement(self):
        for taken in ("0000:00:00 00:00:00", "garbage"):
            with self.subTest(taken=taken):
                self.photo("IMG_5.JPG", self.dated(taken=taken.ljust(19)))
                os.utime(os.path.join(self.photos, "IMG_5.JPG"), (1780442848, 1780442848))
                self.assertIn("20260602_192728.img_5.jpg (no EXIF date: date of the file)", self.run_program("--rename", "--dry-run", TZ="America/Toronto"))
        self.photo("IMG_5.JPG", self.dated())
        self.photo("20260602_192728.img_5.jpg", b"mine")
        self.assertIn("already exists", self.run_program("--rename", "--force"))
        self.assertEqual(self.read("20260602_192728.img_5.jpg"), b"mine")
        self.assertIn("IMG_5.JPG", self.names())

    def test_twins_renamed_apart(self):
        self.photo("IMG_6.JPG", self.dated())
        self.photo("img_6.jpg", self.dated())
        self.run_program("--rename")
        self.assertEqual(self.names(), ["20260602_192728.img_6.2.jpg", "20260602_192728.img_6.jpg"])

    def test_date_name_keeps_the_original(self):
        self.photo("IMG_2111.JPG", self.dated())
        self.run_program("--date-name")
        self.assertEqual(self.names(), ["20260602_192728.img_2111.jpg", "IMG_2111.JPG"])
        self.assertEqual(self.read("20260602_192728.img_2111.jpg"), self.dated())
        self.run_program("--date-name", "--resize", "1200x", "--format", "webp", "IMG_2111.JPG")
        self.assertIn("20260602_192728.img_2111.1200x.webp", self.names())

    def test_configuration_file_created_in_etc_default(self):
        self.run_program("--dry-run", NGINX_TOOLS_CONFIG_CREER="1")
        with open(os.path.join(self.etc, "convert-img.conf"), encoding="utf-8") as f:
            self.assertRegex(f.read(), r"(?m)^#QUALITY=95$")

    def test_wrong_values_refused(self):
        for args in (("--quality", "0"), ("--quality", "101"), ("--format", "gif"), ("--jobs", "x"), ("--quality",), ("--unknown",)):
            with self.subTest(args=args):
                self.assertRegex(self.run_program(*args, code=2), re.compile("ERROR:"))

    HEIF_ENC = r"""#!/usr/bin/env python3
import sys
source, target = open(sys.argv[-1], "rb").read(), sys.argv[sys.argv.index("-o") + 1]
open(target, "wb").write(b"\0\0\0\x18ftypheic " + " ".join(sys.argv[1:3]).encode() + b" " + source)
"""

    def tool(self, name, script):
        path = os.path.join(self.d, "bin", name)
        self.write(path, script.encode())
        os.chmod(path, 0o755)

    def without(self, name):
        """The PATH without a program that this computer may have."""
        folders = []
        for source in self.env["PATH"].split(":"):
            if os.path.lexists(os.path.join(source, name)):
                folder = os.path.join(self.d, "path%d" % len(folders))
                os.mkdir(folder)
                for tool in os.listdir(source):
                    if tool != name:
                        os.symlink(os.path.join(source, tool), os.path.join(folder, tool))
                source = folder
            folders.append(source)
        return ":".join(folders)

    def raw(self, name):
        """A Canon .cr3 (blocks CMT1 and CMT2), or a TIFF file; a Lumix .rw2 has the signature IIU."""
        path = os.path.join(self.photos, name)
        if name.lower().endswith(".cr3"):
            def block(tag, text):
                return b"II*\0" + struct.pack("<IHHHIII", 8, 1, tag, 2, len(text), 26, 0) + text
            self.write(path, b"\0\0\0\x18ftypcrx \0\0\0\x01crx isom....CMT1" + block(0x0110, b"Canon EOS R6\0") + b"....CMT2" + block(0x9003, b"2026:06:02 19:27:28\0"))
            return
        dng(path, 8, 8)
        if name.lower().endswith(".rw2"):
            with open(path, "r+b") as f:
                f.write(b"IIU\0")

    def test_raw_files(self):
        """2026-12-30: .cr3 has the container of .heic; both kinds are read by default, with their date."""
        self.raw("IMG_1.CR3")
        self.raw("P100.RW2")
        out = self.run_program("--dry-run", "--date-name", "--format", "webp", "--from", "cr3,rw2")
        self.assertIn("20260602_192728.img_1.webp", out)
        self.assertIn("20260602_192728.p100.webp", out)
        out = self.run_program("-v", "--format", "webp")
        self.assertEqual(self.names(), ["IMG_1.CR3", "IMG_1.webp", "P100.RW2", "P100.webp"])
        self.assertRegex(out, r"dng:- -auto-orient -profile \S+/exif.jpg \S+/raw.miff")
        self.run_program("--from", "rw2")                                  # auto: JPEG
        self.assertIn("P100.jpg", self.names())
        self.assertNotIn("IMG_1.jpg", self.names())
        self.assertIn("20260602_192728.img_1.cr3", self.run_program("--rename", "--from", "raw", "--dry-run"))

    def test_raw_with_dcraw_emu(self):
        """The program of LibRaw when ImageMagick does not read RAW files: never a file next to the original."""
        self.tool("magick", FAKE.replace('case "$*" in */tile', 'case "$*" in *dng:-*) echo "magick: no decode delegate" >&2; exit 1 ;; esac\ncase "$*" in */tile', 1))
        self.raw("a.cr3")
        self.assertIn("no program reads the RAW files here", self.run_program("--format", "webp", code=1, PATH=self.without("dcraw_emu")))
        self.tool("dcraw_emu", '#!/bin/bash\nfor a in "$@"; do last="$a"; done\n[ -L "$last" ] && echo tiff > "$last.tiff"\n')
        self.run_program("--format", "webp")
        self.assertEqual(self.names(), ["a.cr3", "a.webp"])

    def test_heic_output(self):
        self.raw("a.rw2")
        self.assertIn("heif-enc is missing", self.run_program("--format", "heic", code=2, PATH=self.without("heif-enc")))
        self.assertEqual(self.names(), ["a.rw2"])
        self.tool("heif-enc", self.HEIF_ENC)
        self.run_program("--format", "heic", "--quality", "80")
        self.assertIn(b"ftypheic -q 80", self.read("a.heic"))
        self.photo("b.png", self.PNG)
        self.run_program("b.png", "b.heic")
        self.assertIn(b"ftypheic", self.read("b.heic"))
        self.tool("heif-enc", "#!/bin/sh\necho 'No HEVC encoder available.' >&2\nexit 5\n")
        self.assertIn("an HEVC encoder are needed", self.run_program("--force", "--format", "heic", code=1))
        self.assertIn(b"ftypheic -q 80", self.read("a.heic"))              # the old image is not lost

    def test_avif_output(self):
        """2027-01-01: avifenc first (two kinds of options), otherwise heif-enc -A."""
        self.photo("a.jpg", JFIF)
        nothing = self.without("avifenc")
        self.env["PATH"] = nothing
        if shutil.which("heif-enc", path=nothing) is None:
            self.assertIn("avifenc is missing", self.run_program("--from", "jpg", "--format", "avif", code=2))
        self.tool("heif-enc", self.HEIF_ENC)
        self.run_program("a.jpg", "one.avif")
        self.assertIn(b"ftypheic -q 95", self.read("one.avif"))
        self.env["PATH"] = os.path.join(self.d, "bin") + ":" + nothing
        encoder = '#!/bin/bash\nif [ "$1" = --help ]; then echo "%s"; exit 0; fi\nfor a in "$@"; do last="$a"; done; printf "\\0\\0\\0\\x20ftypavif %%s" "$*" > "$last"\n'
        self.tool("avifenc", encoder % "-q,--qcolor Q")
        self.run_program("--from", "jpg", "--format", "avif", "--quality", "80")
        self.assertRegex(self.read("a.avif"), rb"ftypavif -q 80 --qalpha 80 -d 8 \S+/new\.png")
        self.tool("avifenc", encoder % "--min Q")                          # before version 1.0
        self.run_program("--force", "--from", "jpg", "--format", "avif", "--quality", "80")
        self.assertRegex(self.read("a.avif"), rb"ftypavif --min 12 --max 12 --minalpha 12 --maxalpha 12 -d 8 ")
        self.assertIn("nothing to do", self.run_program("--from", "avif"))
        self.tool("avifenc", "#!/bin/sh\necho 'Failed to encode' >&2\nexit 1\n")
        self.assertIn("cannot write the AVIF file", self.run_program("--force", "--from", "jpg", "--format", "avif", code=1))
        self.assertIn(b"ftypavif", self.read("a.avif"))                    # the old image is not lost

    def test_avif_depth(self):
        """2027-01-01: 8, 10 or 12 bits; above 8, the PNG given to the encoder has 16 bits."""
        self.photo("a.jpg", JFIF)
        self.tool("avifenc", '#!/bin/bash\nif [ "$1" = --help ]; then echo "-q,--qcolor Q"; exit 0; fi\nfor a in "$@"; do last="$a"; done; echo "$*" > "$last"\n')
        for depth, png in (("8", "-depth 8 png:-"), ("10", "-define png:bit-depth=16 -depth 16 png:-"), ("12", "-define png:bit-depth=16 -depth 16 png:-")):
            out = self.run_program("-v", "--force", "--from", "jpg", "--format", "avif", "--avif-depth", depth)
            self.assertIn(png, out)
            self.assertIn(b" -d " + depth.encode() + b" ", self.read("a.avif"))
            self.assertEqual("(" + depth + " bits)" in out, depth != "8")
        self.write(os.path.join(self.etc, "convert-img.conf"), b"AVIF_DEPTH=10\n")
        self.run_program("--force", "--from", "jpg", "--format", "avif")
        self.assertIn(b" -d 10 ", self.read("a.avif"))
        self.tool("heif-enc", self.HEIF_ENC.replace("sys.argv[1:3]", "sys.argv[1:6]"))
        self.env["PATH"] = self.without("avifenc")
        self.run_program("--force", "--from", "jpg", "--format", "avif")
        self.assertIn(b"-q 95 -A -b 10", self.read("a.avif"))
        self.assertIn("8, 10 or 12 bits expected", self.run_program("--avif-depth", "9", code=2))

    def test_kind_of_the_other_formats(self):
        """From the content: a TIFF start is a RAW file only with the extension of one; brand mif1 is HEIC or AVIF."""
        self.photo("a.avif", b"\0\0\0\x20ftypavif" + b" picture")
        self.photo("b.avif", b"\0\0\0\x20ftypmif1" + b" picture")
        self.photo("c.tif", b"II*\0 picture")
        self.photo("d.gif", b"GIF89a picture")
        self.photo("e.bmp", b"BM picture")
        self.raw("f.nef")
        out = self.run_program("-v", "--from", "avif,tif,gif,bmp", "--format", "webp")
        for name, start in (("a", "avif:- -orient TopLeft"), ("b", "avif:- -orient TopLeft"), ("c", r"tiff:-\[0\] -auto-orient"), ("d", r"gif:-\[0\]"), ("e", "bmp:-")):
            self.assertRegex(out, r"\+ magick " + start + r".* < \S+/" + name + r"\.")
        self.assertEqual(self.names(), ["a.avif", "a.webp", "b.avif", "b.webp", "c.tif", "c.webp", "d.gif", "d.webp", "e.bmp", "e.webp", "f.nef"])
        self.run_program("--from", "gif,bmp")                              # auto: PNG
        self.assertIn("d.png", self.names())
        self.assertIn("e.png", self.names())
        out = self.run_program("-v", "--from", "nef", "--format", "tif")
        self.assertRegex(out, r"(?s)dng:- .*-compress Zip tiff:-")
        self.assertIn("f.tiff", self.names())

    def test_av1_decoder_missing(self):
        self.photo("a.avif", b"\0\0\0\x20ftypavif codec")
        out = self.run_program("--from", "avif", "--format", "png", code=1)
        self.assertIn("AV1 decoder missing", out)
        self.assertNotIn("HEVC decoder", out.split("Summary")[1])

    def test_jpeg_xl(self):
        """2027-01-01: a JPEG is packed again without loss (cjxl without -q), and given back by djxl."""
        nothing = self.without("cjxl")
        self.photo("a.jpg", JFIF + b" picture")
        if shutil.which("cjxl", path=nothing) is None:
            self.assertIn("cjxl is missing", self.run_program("--from", "jpg", "--format", "jxl", code=2, PATH=nothing))
        # cjxl here: the options, then the source; --compress_boxes is refused, as by an old version.
        self.tool("cjxl", '#!/bin/bash\ncase "$*" in *--compress_boxes*) echo "Unknown argument" >&2; exit 1 ;; esac\n'
                          '{ printf "\\377\\012"; if [ $# = 2 ]; then printf "jbrd"; else echo "${*:3}"; fi; cat "$1"; } > "$2"\n')
        self.tool("djxl", '#!/bin/bash\nif grep -qaF damaged "$1"; then exit 1; fi\nif [ "${2##*.}" = jpg ]; then tail -c +7 "$1" > "$2"; else echo png > "$2"; fi\n')
        out = self.run_program("--from", "jpg", "--format", "jxl")
        self.assertIn("a.jxl (no loss)", out)
        self.assertEqual(self.read("a.jxl"), b"\xff\x0ajbrd" + self.read("a.jpg"))
        self.assertIn("back.jpg (no loss)", self.run_program("a.jxl", "back.jpg"))
        self.assertEqual(self.read("back.jpg"), self.read("a.jpg"))
        self.run_program("a.jpg", "small.jxl", "--quality", "80")          # a new encoding was asked for
        self.assertTrue(self.read("small.jxl").startswith(b"\xff\x0a-q 80\n"))
        self.run_program("a.jpg", "--format", "jxl", "--resize", "50%")
        self.assertTrue(self.read("a.50%.jxl").startswith(b"\xff\x0a-q 95\n"))
        out = self.run_program("-v", "a.jxl", "--format", "webp")
        self.assertRegex(out, r"\+ magick \S+/source\.png .*-orient TopLeft \S+/raw\.miff")
        self.assertIn("a.webp", self.names())
        self.assertIn("nothing to do", self.run_program("a.jxl"))
        self.photo("b.jxl", b"\xff\x0a damaged")
        self.assertIn("unreadable or damaged JPEG XL file", self.run_program("b.jxl", "--format", "png", code=1))
        self.tool("cjxl", "#!/bin/sh\nexit 1\n")
        self.assertIn("cannot write the JPEG XL file", self.run_program("--force", "--from", "jpg", "--format", "jxl", code=1))
        self.assertIn(b"jbrd", self.read("a.jxl"))                         # the old image is not lost

    def test_jpeg_xl_without_djxl(self):
        self.photo("a.jxl", b"\0\0\0\x0cJXL \r\n\x87\n picture")
        path = self.without("djxl")
        if shutil.which("djxl", path=path) is None:
            out = self.run_program("--from", "all", "--format", "png", code=1, PATH=path)
            self.assertIn("djxl is missing, it reads the JPEG XL files", out)
            self.assertIn("to read the JPEG XL files: ", out)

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
                (("--theme", "9"), 2), (("--quality", "0"), 2), (("--format", "gif"), 2), (("--avif-depth", "9"), 2), (("--from", "raw", "--dry-run"), 0), (("--from", "xyz"), 2), (("--from", "gif,tif,bmp,avif,jxl", "--dry-run"), 0), (("--resize", "big"), 2), (("--max-mb", "x"), 2), (("--rename", "--resize", "50%"), 2), (("--from", "webp"), 0),
                (("--rename", "--dry-run"), 0), (("--date-name", "--resize", "50%", "--dry-run"), 0), (("--color", "blue"), 2), (("--bg-method", "x"), 2), (("--bg-model", "x"), 2), (("--remove-background", "--bg-method", "color"), 1), (("--effect", "3d"), 2), (("--combine", "x.jpg", "a.heic"), 2), (("--combine", "x.gif"), 2),
                (("--effect", "big"), 2), (("--suffix", "a/b"), 2), (("-resize", "@list"), 2), (("-write", "x"), 2), (("--engine", "x"), 2), (("--engine", "gm", "-splice", "1x1"), 2), (("--max-mb", "1", "--dry-run"), 0), (("--jobs", "x"), 2), (("--unknown",), 2), (("-c", "/absent.conf"), 2),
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


class RealPrograms(unittest.TestCase):
    """The real ImageMagick and GraphicsMagick, when they are installed: formats, sizes, orientation."""
    def convert(self, engine, *args):
        env = dict(os.environ, HOME=self.d, NGINX_TOOLS_ETC_DEFAULT=self.d, NGINX_TOOLS_INSTALL="no", NGINX_TOOLS_CONFIG_CREER="0", LANG="en_US.UTF-8")
        r = subprocess.run(["bash", script_path("convert-img.sh"), "-v", "--engine", engine, *args], capture_output=True, text=True, env=env, cwd=self.d, timeout=60,
                           stdin=subprocess.DEVNULL, check=False)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        return r.stdout

    def test_raw_developed(self):
        """A real RAW file (DNG, made here): size, orientation, grey scene that stays grey, EXIF data in the new image."""
        tool = shutil.which("magick") or shutil.which("convert")
        version = subprocess.run([tool, "-version"], capture_output=True, text=True, check=False).stdout if tool else ""
        if "ImageMagick" not in version or not re.search(r"^Delegates.*\braw\b", version, re.MULTILINE):
            self.skipTest("ImageMagick with LibRaw required")
        self.d = tempfile.mkdtemp(prefix="test-rlq-")
        self.addCleanup(shutil.rmtree, self.d, True)
        dng(os.path.join(self.d, "a.dng"), orientation=6)
        for name in ("a.jpg", "a.png"):
            self.convert("imagemagick", "a.dng", name)
            with open(os.path.join(self.d, name), "rb") as f:
                self.assertTrue(f.read(1))
            r = subprocess.run([tool, os.path.join(self.d, name), "-format", "%[EXIF:Model] %[EXIF:DateTimeOriginal]", "info:-"], capture_output=True, text=True, check=True)
            self.assertIn("Canon EOS R6 2026:06:02 19:27:28", r.stdout)
        r = subprocess.run([tool, os.path.join(self.d, "a.png"), "-format", "%w %h", "info:-"], capture_output=True, text=True, check=True)
        self.assertEqual(r.stdout.strip(), "200 320")
        shades = []
        for place in ("+150+40", "+50+40"):                                # the darker quarter is now at the top right
            r = subprocess.run([tool, os.path.join(self.d, "a.png"), "-crop", "1x1" + place, "-depth", "8", "rgb:-"], capture_output=True, check=True)
            self.assertLess(max(r.stdout) - min(r.stdout), 8, list(r.stdout))
            shades.append(r.stdout[1])
        self.assertLess(shades[0] + 30, shades[1])

    @unittest.skipUnless(shutil.which("magick") or shutil.which("convert"), "ImageMagick required")
    def test_tiff_gif_and_bmp(self):
        """Real files: the pages and the images of an animation give one image, the size is kept."""
        tool = shutil.which("magick") or shutil.which("convert")
        self.d = tempfile.mkdtemp(prefix="test-rlq-")
        self.addCleanup(shutil.rmtree, self.d, True)
        for name in ("a.gif", "b.tif", "c.bmp"):
            colors = ["xc:red"] if name == "c.bmp" else ["xc:red", "xc:blue"]
            subprocess.run([tool, "-size", "40x30", *colors, os.path.join(self.d, name)], check=True)
            for target in (name[0] + ".png", name[0] + ".webp"):
                self.convert("imagemagick", name, target)
                r = subprocess.run([tool, os.path.join(self.d, target), "-format", "%w %h %[fx:p{1,1}.r>0.9]\n", "info:-"], capture_output=True, text=True, check=True)
                self.assertEqual(r.stdout.split("\n"), ["40 30 1", ""], target)

    def check(self, engine):
        self.d = tempfile.mkdtemp(prefix="test-rlq-")
        self.addCleanup(shutil.rmtree, self.d, True)

        def chunk(name, data):
            return struct.pack(">I", len(data)) + name + data + struct.pack(">I", zlib.crc32(name + data))
        rows = b"".join(b"\0" + bytes((200, 30, 30)) * 60 for _ in range(40))
        with open(os.path.join(self.d, "a.png"), "wb") as f:
            f.write(b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", 60, 40, 8, 2, 0, 0, 0)) + chunk(b"IDAT", zlib.compress(rows)) + chunk(b"IEND", b""))
        self.convert(engine, "a.png", "a.jpg")
        with open(os.path.join(self.d, "a.jpg"), "rb") as f:
            jpeg = f.read()
        self.assertTrue(jpeg.startswith(b"\xff\xd8\xff"))
        exif = b"Exif\0\0MM\0*" + struct.pack(">IHHHIHHI", 8, 1, 0x0112, 3, 1, 6, 0, 0)
        with open(os.path.join(self.d, "turned.jpg"), "wb") as f:
            f.write(jpeg[:2] + b"\xff\xe1" + struct.pack(">H", len(exif) + 2) + exif + jpeg[2:])
        for size, expected in (("30x", "30x45"), ("x30", "20x30"), ("50%", "20x30"), ("33x21", "33x21")):
            for extension in ("jpg", "png", "webp"):
                with self.subTest(engine=engine, size=size, extension=extension):
                    name = f"b.{size.strip('%')}.{extension}"
                    self.assertIn(f"{name} ({expected})", self.convert(engine, "--resize", size, "turned.jpg", name))
                    with open(os.path.join(self.d, name), "rb") as f:
                        self.assertNotIn(struct.pack(">HHIH", 0x0112, 3, 1, 6), f.read())
        out = self.convert(engine, "a.png", "-resize", "90x90^", "-gravity", "center", "-extent", "90x90", "-quality", "91", "a.square.webp")
        self.assertIn("a.square.webp (90x90)", out)
        out = self.convert(engine, "--remove-background", "a.png")
        self.assertIn("a.nobg.png (background removed: color)", out)
        # The date of the shot goes through every step.
        dated = b"Exif\0\0MM\0*" + struct.pack(">IHHHIII", 8, 1, 0x8769, 4, 1, 26, 0) + struct.pack(">HHHIII", 1, 0x9003, 2, 20, 44, 0) + b"2026:06:02 19:27:28\0"
        with open(os.path.join(self.d, "dated.jpg"), "wb") as f:
            f.write(jpeg[:2] + b"\xff\xe1" + struct.pack(">H", len(dated) + 2) + dated + jpeg[2:])
        self.convert(engine, "--remove-background", "dated.jpg")
        with open(os.path.join(self.d, "dated.nobg.png"), "rb") as f:
            self.assertRegex(f.read(), rb"(?s)eXIf.*2026:06:02 19:27:28\0|Raw profile type exif")
        with open(os.path.join(self.d, "a.nobg.png"), "rb") as f:
            png = f.read()
        self.assertTrue(png[25] in (4, 6) or b"tRNS" in png, "no transparency")
        for effect in ("none", "frame", "shadow", "3d"):
            for size, expected in (("301x201", "301x201"), ("300x", "300x")):
                with self.subTest(engine=engine, effect=effect, size=size):
                    out = self.convert(engine, "--force", "--combine", "four.jpg", "--effect", effect, "--resize", size, "a.png", "a.jpg", "turned.jpg", "a.png")
                    self.assertIn(f"four.jpg ({expected}", out)

    @unittest.skipUnless(shutil.which("magick") or shutil.which("convert"), "ImageMagick is not installed")
    def test_imagemagick(self):
        self.check("imagemagick")

    @unittest.skipUnless(shutil.which("gm"), "GraphicsMagick is not installed")
    def test_graphicsmagick(self):
        self.check("graphicsmagick")


if __name__ == "__main__":
    unittest.main()
