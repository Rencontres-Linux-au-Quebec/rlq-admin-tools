"""apps/_disk_writers.py (host-perf-audit.py --disk-writers): who writes to the disks, from a fake /proc tree.

Covers: the guest read from the cgroup (LXC, VM, host), the bytes written between two reads, a process that starts during the
window, a pid reused by another program, a process that ends, and the byte formatting."""

import importlib.util
import os
import tempfile
import unittest

ENVIRONNEMENT = "commun"

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)


def charger():
    spec = importlib.util.spec_from_file_location("disk_writers_t", os.path.join(ROOT, "apps", "_disk_writers.py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


DW = charger()


def processus(proc, pid, comm, written, cgroup):
    d = os.path.join(proc, str(pid))
    os.makedirs(d, exist_ok=True)
    with open(os.path.join(d, "io"), "w") as f:
        f.write(f"rchar: 1\nwrite_bytes: {written}\ncancelled_write_bytes: 0\n")
    with open(os.path.join(d, "comm"), "w") as f:
        f.write(comm + "\n")
    with open(os.path.join(d, "cgroup"), "w") as f:
        f.write(f"0::{cgroup}\n")


class GuestDepuisCgroup(unittest.TestCase):
    def test_lxc_and_vm_and_host(self):
        self.assertEqual(DW.guest_from_cgroup("0::/lxc.payload.105/system.slice/x.service"), "lxc 105")
        self.assertEqual(DW.guest_from_cgroup("0::/lxc/106/ns/init.scope"), "lxc 106")
        self.assertEqual(DW.guest_from_cgroup("0::/qemu.slice/430.scope"), "vm 430")
        self.assertEqual(DW.guest_from_cgroup("0::/system.slice/postgresql.service"), "host")
        self.assertEqual(DW.guest_from_cgroup(None), "host")


class LectureEtDelta(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="test-rlq-dw-")
        self.proc = os.path.join(self.tmp, "proc")
        os.makedirs(self.proc)
        processus(self.proc, 100, "postgres", 1000, "/lxc.payload.105/x")
        processus(self.proc, 200, "kvm", 5000, "/qemu.slice/430.scope")
        processus(self.proc, 300, "sshd", 50, "/system.slice/ssh.service")
        processus(self.proc, 400, "gone", 7000, "/system.slice/x")

    def test_delta_and_order(self):
        before = DW.read_proc_writes(self.proc)
        processus(self.proc, 100, "postgres", 4000, "/lxc.payload.105/x")   # +3000
        processus(self.proc, 200, "kvm", 5100, "/qemu.slice/430.scope")     # +100
        processus(self.proc, 300, "sshd", 50, "/system.slice/ssh.service")  # +0
        os.remove(os.path.join(self.proc, "400", "io"))                     # ended during the window
        processus(self.proc, 500, "rsync", 900, "/system.slice/r")          # started during the window: counted from 0
        after = DW.read_proc_writes(self.proc)
        self.assertNotIn("400", after)
        rows = DW.writers_delta(before, after)
        self.assertEqual([(r[0], r[2]) for r in rows], [(3000, "postgres"), (900, "rsync"), (100, "kvm")])
        self.assertEqual(rows[0][3], "lxc 105")
        self.assertEqual(DW.sum_by(rows, 3), [("lxc 105", 3000), ("host", 900), ("vm 430", 100)])

    def test_reused_pid_counts_from_zero(self):
        before = DW.read_proc_writes(self.proc)
        processus(self.proc, 100, "other", 200, "/system.slice/o")          # same pid, other program
        after = DW.read_proc_writes(self.proc)
        rows = DW.writers_delta(before, after)
        self.assertEqual([(r[0], r[2]) for r in rows], [(200, "other")])

    def test_missing_proc_returns_nothing(self):
        self.assertEqual(DW.read_proc_writes(os.path.join(self.tmp, "absent")), {})


class Formats(unittest.TestCase):
    def test_human_bytes(self):
        self.assertEqual(DW.human_bytes(512), "512 B")
        self.assertEqual(DW.human_bytes(2048), "2.0 KiB")


if __name__ == "__main__":
    unittest.main()
