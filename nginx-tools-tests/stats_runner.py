#!/usr/bin/env python3
# ========================================================================================================================
# Copyright (C) 2026 Services-Conseils Linux
# Copyright (C) 2026 Rencontres Linux au Quebec contributors
#
# This program is free software: you can redistribute it and/or modify it under the terms of the GNU Affero General Public
# License as published by the Free Software Foundation, either version 3 of the License, or (at your option) any later version.
# Full text: https://www.gnu.org/licenses/agpl-3.0.html
# ========================================================================================================================
"""Test runner of run-all.sh with statistics (run-all.sh 1.188).

  stats_runner.py --run STATS.json MODULE…   like « python3 -m unittest -v MODULE… » (same output, read by run-all.sh), and writes for each
                                             test: module, program, kind, duration, result; plus the resources of the pass (CPU, memory, I/O)
  stats_runner.py --run STATS.json --jobs N [--history FILE] MODULE...
                                             the same, in N worker processes at the same time (chunks of tests, longest first; a chunk
                                             never mixes two modules). FILE keeps the duration of each test between runs, to plan the next one
  stats_runner.py [--total SECONDS] --report STATS.json…
                                             the statistics table (one file per awk pass), in the display language (NGINX_TOOLS_I18N_LANGUE)

Kind of a test, measured while it runs (never declared by hand):
  unit         calls functions of the programs in this process, launches nothing;
  functional   launches a program (subprocess) and checks its output, files and exit code;
  interactive  drives a program in a real pseudo-terminal (pty: questions, Ctrl-C, keys);
  conformity   static checks of files (conventions, nginx configuration…): module with NATURE_TESTS = "conformité".
"""
import json
import os
import pty
import re
import resource
import shutil
import subprocess
import sys
import tempfile
import time
import unicodedata
import unittest

__version__ = "1.7.20261216.162544"
HERE = os.path.dirname(os.path.abspath(__file__))
PROG_DIR = os.environ.get("TEST_SCRIPTS_DIR") or os.path.dirname(HERE)
KINDS = ("unit", "functional", "interactive", "conformity")
TEXTS = {
    "fr": {"title": "Statistiques des tests", "duration": "Durée", "whole": "Durée totale de run-all.sh", "of_tests": "dont tests", "passes": "passes awk", "cpu": "CPU", "user": "utilisateur", "system": "système",
           "memory": "Mémoire max. d'un processus", "io": "Disque", "read": "lu", "written": "écrit", "processes": "Programmes lancés",
           "tests": "tests", "program": "Programme", "unit": "unitaires", "functional": "fonctionnels", "interactive": "interactifs", "conformity": "conformité",
           "skipped": "désactivés", "failed": "échecs", "total": "TOTAL", "slowest": "Les plus lents", "kinds": "Nature",
           "legend": "unitaires = fonctions appelées sans lancer de programme · fonctionnels = programme lancé, sortie vérifiée · "
                     "interactifs = vrai pseudo-terminal (questions, Ctrl-C) · conformité = fichiers vérifiés sans exécution",
           "transversal": "(transversal)", "parallel": "en parallèle", "none": "aucune statistique (passe interrompue ?)"},
    "en": {"title": "Test statistics", "duration": "Duration", "whole": "Total duration of run-all.sh", "of_tests": "of which tests", "passes": "awk pass(es)", "cpu": "CPU", "user": "user", "system": "system",
           "memory": "Max. memory of one process", "io": "Disk", "read": "read", "written": "written", "processes": "Programs launched",
           "tests": "tests", "program": "Program", "unit": "unit", "functional": "functional", "interactive": "interactive", "conformity": "conformity",
           "skipped": "skipped", "failed": "failed", "total": "TOTAL", "slowest": "Slowest", "kinds": "Kind",
           "legend": "unit = functions called without launching a program · functional = program launched, output checked · "
                     "interactive = real pseudo-terminal (questions, Ctrl-C) · conformity = files checked without running anything",
           "transversal": "(cross-cutting)", "parallel": "in parallel", "none": "no statistics (interrupted pass?)"},
}


def width(text):
    """Columns taken on a terminal: accents count 1, a wide East Asian character 2, a combining mark 0."""
    return sum(0 if unicodedata.combining(c) else 2 if unicodedata.east_asian_width(c) in ("W", "F") else 1 for c in text)


def pad(text, n, right=False):
    """`text` padded to `n` COLUMNS (not characters: « Durée » and « Duration » line up the same way)."""
    space = " " * max(0, n - width(text))
    return space + text if right else text + space


def program_of(module):
    """Program tested by a module: PROGRAMME = "…" in the module, otherwise derived from its name (test_app_log_live -> app-log-live.py,
    test_cache_ip -> apps/_cache_ip.py), otherwise cross-cutting."""
    name = module[5:] if module.startswith("test_") else module
    for candidate in (name.replace("_", "-") + ".py", name.replace("_", "-") + ".sh", os.path.join("apps", "_" + name + ".py"), os.path.join("apps", "_" + name + ".sh")):
        if os.path.isfile(os.path.join(PROG_DIR, candidate)):
            return candidate
    return None


class Probe:
    """Counts, during ONE test, the programs it launches (subprocess) and the pseudo-terminals it opens (pty.fork, os.forkpty)."""
    def __init__(self):
        self.spawned = self.ptys = self.total = 0
        original_init, original_fork, original_forkpty = subprocess.Popen.__init__, pty.fork, os.forkpty
        probe = self

        def popen_init(self_, *a, **k):
            probe.spawned += 1
            probe.total += 1
            return original_init(self_, *a, **k)

        def fork():
            probe.ptys += 1
            probe.total += 1
            return original_fork()

        def forkpty():
            probe.ptys += 1
            probe.total += 1
            return original_forkpty()
        self._originals = (original_init, original_fork, original_forkpty)
        subprocess.Popen.__init__, pty.fork, os.forkpty = popen_init, fork, forkpty

    def uninstall(self):
        subprocess.Popen.__init__, pty.fork, os.forkpty = self._originals

    def reset(self):
        self.spawned = self.ptys = 0


SYSTEM_STATE_DIR = "/var/lib/nginx-tools"     # where the tools write as root; a test must never leave a file there


def _system_files():
    """Names in SYSTEM_STATE_DIR now (empty if the folder does not exist)."""
    try:
        return set(os.listdir(SYSTEM_STATE_DIR))
    except OSError:
        return set()


class StatsResult(unittest.TextTestResult):
    probe = None
    records = []

    def startTest(self, test):
        self._t0 = time.monotonic()
        self._system_before = _system_files()
        self.probe.reset()
        self._outcome = "ok"
        # 1.3: the class of the running test, read by the awk wrapper of run-all.sh (the other awk passes rerun only the classes that
        # executed awk). Empty outside a test (setUpModule, setUpClass): a program launched there counts for its whole module.
        cls = type(test)
        os.environ[CLASS_ENV] = "" if cls.__module__.startswith("unittest") else f"{cls.__module__}.{cls.__qualname__}"
        super().startTest(test)

    def _set(self, outcome):
        self._outcome = outcome

    def addFailure(self, test, err):
        self._set("failed")
        super().addFailure(test, err)

    def addError(self, test, err):
        self._set("failed")
        super().addError(test, err)

    def addSkip(self, test, reason):
        self._set("skipped")
        super().addSkip(test, reason)

    def addSubTest(self, test, subtest, err):
        if err is not None:                                       # a failed subTest() makes its test failed (unittest counts it on its own)
            self._set("failed")
        super().addSubTest(test, subtest, err)

    def addExpectedFailure(self, test, err):
        self._set("ok")
        super().addExpectedFailure(test, err)

    def addUnexpectedSuccess(self, test):
        self._set("failed")
        super().addUnexpectedSuccess(test)

    def stopTest(self, test):
        super().stopTest(test)
        os.environ[CLASS_ENV] = ""
        module = type(test).__module__
        nature = getattr(sys.modules.get(module), "NATURE_TESTS", "")
        if self.probe.ptys:
            kind = "interactive"
        elif self.probe.spawned:
            kind = "functional"
        elif nature == "conformité":
            kind = "conformity"
        else:
            kind = "unit"
        # A file created in the system folder during this test: the test is failed in the statistics and the name is printed.
        # Several workers run at the same time: when two tests of two workers write together, both names are shown.
        created = sorted(_system_files() - self._system_before)
        for name in created:
            self._outcome = "failed"
            print(f"  [ÉCRIT SUR LE SYSTÈME / WRITTEN ON THE SYSTEM] {test.id()} a créé {SYSTEM_STATE_DIR}/{name} "
                  f"/ created {SYSTEM_STATE_DIR}/{name}", file=sys.stderr, flush=True)
        explicit = getattr(sys.modules.get(module), "PROGRAMME", None)
        if not isinstance(explicit, str):          # a test module may define PROGRAMME = <module> (test_record): only a name counts
            explicit = None
        self.records.append({"id": test.id(), "module": module, "program": explicit or program_of(module), "kind": kind,
                             "seconds": round(time.monotonic() - self._t0, 3), "result": self._outcome})


def run(stats_path, modules):
    probe = Probe()
    StatsResult.probe = probe
    t0, io0 = time.monotonic(), _io()
    suite = unittest.defaultTestLoader.loadTestsFromNames(modules)
    result = unittest.TextTestRunner(verbosity=2, resultclass=StatsResult).run(suite)
    self_ru, children = resource.getrusage(resource.RUSAGE_SELF), resource.getrusage(resource.RUSAGE_CHILDREN)
    io1 = _io()
    data = {"version": __version__, "awk": os.path.basename(os.environ.get("TEST_AWK", "awk")), "ended": round(time.time(), 2), "seconds": round(time.monotonic() - t0, 2),
            "cpu_user": round(self_ru.ru_utime + children.ru_utime, 2), "cpu_system": round(self_ru.ru_stime + children.ru_stime, 2),
            "max_rss_kb": max(self_ru.ru_maxrss, children.ru_maxrss), "processes": probe.total,
            "read_bytes": io1[0] - io0[0], "write_bytes": io1[1] - io0[1], "tests": StatsResult.records}
    try:
        with open(stats_path, "w", encoding="utf-8") as f:
            json.dump(data, f)
    except OSError as e:
        print(f"stats_runner.py: {e}", file=sys.stderr)
    return 0 if result.wasSuccessful() else 1


CLASS_ENV = "RLQ_TEST_CLASS"            # 1.3: set during each test: module.Class of the running test (read by the awk wrapper of run-all.sh)
MODULE_ENV = "RLQ_TEST_MODULE"          # set in each worker: name of the test module it runs (read by the awk wrapper of run-all.sh)
# 1.5: not anchored at the end of the output any more: a test that prints on sys.stdout (block-buffered in a file) gets its text
# flushed at the exit of the worker, AFTER the summary that unittest writes on stderr. The LAST summary is taken; what follows it is kept.
SUMMARY_RE = re.compile(r"\n?-{70}\nRan (\d+) tests? in [0-9.]+s\n\n(OK|FAILED)(?: \(([^)]*)\))?[ \t]*(?:\n|\Z)")
DEFAULT_ESTIMATE = 2.0                   # seconds assumed for a test never measured before


def _flatten(suite):
    for item in suite:
        if isinstance(item, unittest.TestSuite):
            yield from _flatten(item)
        else:
            yield item


def load_history(path):
    """{test id: seconds} measured by the previous runs (empty if absent or unreadable)."""
    try:
        with open(path, encoding="utf-8") as f:
            data = json.load(f)
        return {k: float(v) for k, v in data.items()} if isinstance(data, dict) else {}
    except (OSError, ValueError, TypeError):
        return {}


def save_history(path, history, records):
    """Updates the durations of the tests that ran (the others are kept); atomic write, errors ignored (cache only)."""
    # 1.6: the file as it is NOW (run-all.sh 1.217 runs several passes at the same time: the durations saved by the other
    # passes since this one started are kept, not overwritten by the copy read at its start).
    history = dict(history)
    history.update(load_history(path))
    for r in records:
        if r.get("result") != "skipped":
            history[r["id"]] = r["seconds"]
    try:
        os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
        tmp = f"{path}.{os.getpid()}.tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(history, f, sort_keys=True)
        os.replace(tmp, path)
    except OSError:
        pass


def plan(modules, jobs, history):
    """Splits the tests into chunks: [(module, [names], estimated seconds)]. A chunk never mixes two modules (the worker announces
    its module to the awk wrapper). A small module is one chunk (setUpModule once); a long one is cut by class, a long class by
    slices of methods (setUpClass then runs once per slice). Target size: about a third of the share of one job."""
    suite = unittest.defaultTestLoader.loadTestsFromNames(modules)
    requested = {}                                               # module -> names asked for it (module, or module.Class)
    for name in modules:
        requested.setdefault(name.split(".")[0], []).append(name)
    known = sorted(history.values())
    default = known[len(known) // 2] if known else DEFAULT_ESTIMATE
    per_module = {}                                              # module -> {class -> [(id, estimate)]}, in loading order
    for test in _flatten(suite):
        cls = type(test)
        if cls.__module__.startswith("unittest"):                # import error or module skipped: _FailedTest / ModuleSkipped named after the module
            name = getattr(test, "_testMethodName", "") or test.id()
            per_module.setdefault(name, {}).setdefault("", []).append((name, default))
            continue
        per_module.setdefault(cls.__module__, {}).setdefault(cls.__qualname__, []).append((test.id(), history.get(test.id(), default)))
    total = sum(e for classes in per_module.values() for tests in classes.values() for _, e in tests)
    target = max(total / (max(jobs, 1) * 3), 20.0)
    chunks = []
    for module, classes in per_module.items():
        module_est = sum(e for tests in classes.values() for _, e in tests)
        if module_est <= target or jobs <= 1:
            chunks.append((module, requested.get(module, [module]), module_est))     # 1.3: only the classes asked (module.Class), not the whole module
            continue
        names, est = [], 0.0
        for cls, tests in classes.items():
            cls_est = sum(e for _, e in tests)
            if cls and cls_est > target:                         # a long class: slices of consecutive methods
                part, part_est = [], 0.0
                for tid, e in tests:
                    if part and part_est + e > target:
                        chunks.append((module, part, part_est))
                        part, part_est = [], 0.0
                    part.append(tid)
                    part_est += e
                if part:
                    chunks.append((module, part, part_est))
                continue
            if names and est + cls_est > target:
                chunks.append((module, names, est))
                names, est = [], 0.0
            names.append(f"{module}.{cls}" if cls else module)
            est += cls_est
        if names:
            chunks.append((module, names, est))
    return chunks


def _merge_summary(text, counts):
    """Removes the final summary of a worker's output and adds its counters to `counts`; None if the summary is missing (crash)."""
    m = None
    for m in SUMMARY_RE.finditer(text):                    # the last summary of the output (a test may print one of its own)
        pass
    if not m:
        return text, None
    counts["ran"] += int(m.group(1))
    for pair in (m.group(3) or "").split(","):
        key, _, value = pair.strip().partition("=")
        if key and value.isdigit():
            counts[key] = counts.get(key, 0) + int(value)
    return text[:m.start()] + "\n" + text[m.end():], m.group(2) == "OK"


def run_parallel(stats_path, modules, jobs, history_path=None):
    """Same output and statistics file as run(), but the chunks of plan() run in `jobs` worker processes at the same time
    (longest first). The tests mostly wait (pauses, delays, pseudo-terminals): running several at once saves most of the time."""
    t0 = time.monotonic()
    history = load_history(history_path) if history_path else {}
    chunks = plan(modules, jobs, history)
    work = tempfile.mkdtemp(prefix="rlq-runner-")
    order = {id(c): i for i, c in enumerate(chunks)}
    pending = sorted(chunks, key=lambda c: -c[2])
    running, done = [], []
    try:
        while pending or running:
            while pending and len(running) < max(jobs, 1):
                chunk = pending.pop(0)
                i = order[id(chunk)]
                out = open(os.path.join(work, f"{i}.out"), "w", encoding="utf-8")
                env = dict(os.environ, **{MODULE_ENV: chunk[0]}, PYTHONUNBUFFERED="1")    # 1.5: the output of the tests in order, before the summary
                proc = subprocess.Popen([sys.executable, "-W", "ignore", os.path.abspath(__file__), "--worker", os.path.join(work, f"{i}.json"), *chunk[1]],
                                        stdout=out, stderr=subprocess.STDOUT, env=env, cwd=os.getcwd())
                running.append((proc, out, i, chunk))
            time.sleep(0.2)
            for item in list(running):
                if item[0].poll() is not None:
                    item[1].close()
                    running.remove(item)
                    done.append(item)
        counts, ok, records = {"ran": 0}, True, []
        data = {"version": __version__, "awk": os.path.basename(os.environ.get("TEST_AWK", "awk")), "ended": round(time.time(), 2), "jobs": jobs, "cpu_user": 0.0, "cpu_system": 0.0,
                "max_rss_kb": 0, "processes": 0, "read_bytes": 0, "write_bytes": 0}
        for proc, _, i, chunk in sorted(done, key=lambda d: d[2]):
            with open(os.path.join(work, f"{i}.out"), encoding="utf-8", errors="replace") as f:
                text, chunk_ok = _merge_summary(f.read(), counts)
            sys.stdout.write(text.rstrip("\n") + "\n" if text.strip() else "")
            if chunk_ok is None:                                             # worker stopped without its summary (crash, killed)
                counts["errors"] = counts.get("errors", 0) + 1
                sys.stdout.write(f"ERROR: worker of {chunk[0]} stopped without a result (exit code {proc.returncode}) : {' '.join(chunk[1])}\n")
            ok = ok and bool(chunk_ok)
            try:
                with open(os.path.join(work, f"{i}.json"), encoding="utf-8") as f:
                    part = json.load(f)
            except (OSError, ValueError):
                continue
            records += part.get("tests", [])
            for key in ("cpu_user", "cpu_system", "processes", "read_bytes", "write_bytes"):
                data[key] += part.get(key, 0)
            data["max_rss_kb"] = max(data["max_rss_kb"], part.get("max_rss_kb", 0))
        seconds = time.monotonic() - t0
        details = [f"{k}={v}" for k, v in counts.items() if k != "ran" and v]
        sys.stdout.write("\n" + "-" * 70 + f"\nRan {counts['ran']} test{'s' if counts['ran'] != 1 else ''} in {seconds:.3f}s\n\n"
                         + ("OK" if ok else "FAILED") + (f" ({', '.join(details)})" if details else "") + "\n")
        sys.stdout.flush()
        data.update(seconds=round(seconds, 2), cpu_user=round(data["cpu_user"], 2), cpu_system=round(data["cpu_system"], 2), tests=records)
        try:
            with open(stats_path, "w", encoding="utf-8") as f:
                json.dump(data, f)
        except OSError as e:
            print(f"stats_runner.py: {e}", file=sys.stderr)
        if history_path:
            save_history(history_path, history, records)
        return 0 if ok else 1
    finally:
        for proc, out, _, _ in running:                      # interrupted (Ctrl+C, TERM): no orphan worker
            proc.kill()
            out.close()
        shutil.rmtree(work, ignore_errors=True)


def _io():
    """(bytes read, bytes written) on disk by this process and its finished children (/proc/self/io; children: rusage blocks × 512)."""
    try:
        with open("/proc/self/io", encoding="ascii") as f:
            values = dict(line.split(": ") for line in f.read().splitlines())
        own = (int(values.get("read_bytes", 0)), int(values.get("write_bytes", 0)))
    except (OSError, ValueError):
        own = (0, 0)
    ru = resource.getrusage(resource.RUSAGE_CHILDREN)
    return own[0] + ru.ru_inblock * 512, own[1] + ru.ru_oublock * 512


def size(n):
    for unit in ("o", "Kio", "Mio", "Gio"):
        if n < 1024 or unit == "Gio":
            return f"{n:.0f} {unit}" if unit == "o" else f"{n:.1f} {unit}"
        n /= 1024
    return str(n)


def duration(s):
    m, s = divmod(int(round(s)), 60)
    h, m = divmod(m, 60)
    return f"{h} h {m:02d} min {s:02d} s" if h else f"{m} min {s:02d} s" if m else f"{s} s"


def pass_details(p, t):
    """« (812 tests, 4 en parallèle) » for a pass run by run_parallel(); nothing for an old statistics file (one process, all tests)."""
    if not p.get("jobs"):
        return ""
    return f" ({len(p.get('tests', []))} {t['tests']}, {p['jobs']} {t['parallel']})"


def report(paths, lang=None, color=None, whole=None):
    lang = lang or ("en" if os.environ.get("NGINX_TOOLS_I18N_LANGUE", "fr").startswith("en") else "fr")
    t = TEXTS[lang]
    color = sys.stdout.isatty() if color is None else color
    bold = (lambda s: f"\x1b[1m{s}\x1b[0m") if color else (lambda s: s)
    cyan = (lambda s: f"\x1b[36m{s}\x1b[0m") if color else (lambda s: s)
    passes = []
    for p in paths:
        try:
            with open(p, encoding="utf-8") as f:
                passes.append(json.load(f))
        except (OSError, ValueError):
            continue
    print()
    print(cyan(f"=== {t['title']} ==="))
    if not passes:
        print("  " + t["none"])
        return 0
    # 1.7: the passes can run AT THE SAME TIME (run-all.sh 1.217): the time of the tests is from the first start to the last end,
    # not the sum of the passes (it counted the overlapping minutes twice). Passes without "ended" (older files): the sum, as before.
    if all("ended" in p for p in passes):
        total_s = max(p["ended"] for p in passes) - min(p["ended"] - p["seconds"] for p in passes)
    else:
        total_s = sum(p["seconds"] for p in passes)
    rows = ([(t["whole"], duration(whole))] if whole else []) + [
            (t["of_tests"] if whole else t["duration"], f"{duration(total_s)} - {len(passes)} {t['passes']} (" + ", ".join(f"{p['awk']} {duration(p['seconds'])}" + pass_details(p, t) for p in passes) + ")"),
            (t["cpu"], f"{sum(p['cpu_user'] for p in passes):.1f} s {t['user']}, {sum(p['cpu_system'] for p in passes):.1f} s {t['system']}"),
            (t["memory"], size(max(p["max_rss_kb"] for p in passes) * 1024)),
            (t["io"], f"{size(sum(p['read_bytes'] for p in passes))} {t['read']}, {size(sum(p['write_bytes'] for p in passes))} {t['written']}"),
            (t["processes"], str(sum(p["processes"] for p in passes)))]
    label_w = max(width(r[0]) for r in rows)
    for label, value in rows:
        print(f"  {pad(label, label_w)} : {value}")
    first = passes[0]["tests"]                                   # the table: first pass (the others run the same tests with another awk)
    per = {}
    for r in first:
        key = r["program"] or t["transversal"]
        row = per.setdefault(key, {"tests": 0, "seconds": 0.0, "skipped": 0, "failed": 0, **{k: 0 for k in KINDS}})
        row["tests"] += 1
        row["seconds"] += r["seconds"]
        row[r["kind"]] += 1
        if r["result"] in ("skipped", "failed"):
            row[r["result"]] += 1
    cols = [t["program"], t["tests"]] + [t[k] for k in KINDS] + [t["skipped"], t["failed"], t["duration"]]
    body = [[name, str(v["tests"])] + [str(v[k]) for k in KINDS] + [str(v["skipped"]), str(v["failed"]), duration(v["seconds"])]
            for name, v in sorted(per.items(), key=lambda x: (x[0].startswith("("), x[0].lower()))]
    totals = [t["total"], str(len(first))] + [str(sum(v[k] for v in per.values())) for k in KINDS] + \
             [str(sum(v["skipped"] for v in per.values())), str(sum(v["failed"] for v in per.values())), duration(sum(v["seconds"] for v in per.values()))]
    widths = [max(width(row[i]) for row in [cols] + body + [totals]) for i in range(len(cols))]

    def line(cells, style=lambda s: s):
        return "  " + "  ".join(style(pad(c, widths[i], right=i > 0)) for i, c in enumerate(cells))
    print()
    print(line(cols, bold))
    for row in body:
        print(line(row))
    print(line(totals, bold))
    print("  " + t["legend"])
    slow = sorted(first, key=lambda r: -r["seconds"])[:5]
    if slow:
        print(f"  {t['slowest']} : " + " · ".join(f"{r['id'].split('.', 1)[-1]} ({r['seconds']:.1f} s)" for r in slow))
    return 0


def main(argv):
    if argv[1:2] == ["--version"]:
        print(f"stats_runner.py version {__version__}")
        return 0
    if len(argv) >= 4 and argv[1] in ("--worker", "--run"):
        # 1.3: the isolation of helpers.py (NGINX_TOOLS_CONFIG_CREER=0, NGINX_TOOLS_ETC_DEFAULT, results table off, language...) for EVERY
        # module, also those that do not import it: test_test_rules, test_nginx_hardening_ipv6... created /etc/default/nginx-hardening.conf
        # and /etc/default/app-default.conf on the machine running the suite.
        sys.path.insert(0, HERE)
        try:
            import helpers  # noqa: F401
        except Exception as e:                                                     # an old suite without helpers.py: run as before
            print(f"stats_runner.py: helpers.py not loaded ({e})", file=sys.stderr)
    if len(argv) >= 4 and argv[1] == "--worker":                                   # one chunk of run_parallel(), in its own process
        return run(argv[2], argv[3:])
    if len(argv) >= 4 and argv[1] == "--run":
        jobs, history, names, rest = 0, None, [], argv[3:]
        while rest:
            a = rest.pop(0)
            if a == "--jobs" and rest:
                jobs = int(rest.pop(0)) if rest[0].isdigit() else 0
            elif a == "--history" and rest:
                history = rest.pop(0)
            elif not a.startswith("-"):                                            # '-v' of the former command line: the output is always verbose
                names.append(a)
        if jobs >= 1:
            return run_parallel(argv[2], names, jobs, history)
        return run(argv[2], names)
    whole = None
    if len(argv) >= 3 and argv[1] == "--total":
        try:
            whole = float(argv[2])
        except ValueError:
            pass
        argv = argv[:1] + argv[3:]
    if len(argv) >= 3 and argv[1] == "--report":
        return report(argv[2:], whole=whole)
    print(__doc__, file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
