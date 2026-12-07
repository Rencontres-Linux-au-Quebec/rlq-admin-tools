"""app-log-live.py 1.234 : une session lancée à la main signale le service --daemon qui tourne déjà (même sans systemd), et sa version ;
le service écrit son pid et sa version dans service-status.json, pour qu'une session sache si elle a la même version."""
ENVIRONNEMENT = "commun"
import importlib.util
import json
import os
import tempfile
import unittest

from helpers import script_path


def charger():
    spec = importlib.util.spec_from_file_location("app_log_live_fond", script_path("app-log-live.py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def processus(proc, pid, *argv):
    dossier = os.path.join(proc, str(pid))
    os.makedirs(dossier, exist_ok=True)
    with open(os.path.join(dossier, "cmdline"), "wb") as f:
        f.write(b"".join(a.encode() + b"\0" for a in argv))


class ServiceEnFond(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.module = charger()

    def setUp(self):
        self.dossier = tempfile.mkdtemp(prefix="test-rlq-service-")
        self.proc = os.path.join(self.dossier, "proc")
        os.makedirs(self.proc)
        self.ancien = os.environ.get("APP_LOG_LIVE_STATE_DIR")
        os.environ["APP_LOG_LIVE_STATE_DIR"] = os.path.join(self.dossier, "etat")

    def tearDown(self):
        if self.ancien is None:
            os.environ.pop("APP_LOG_LIVE_STATE_DIR", None)
        else:
            os.environ["APP_LOG_LIVE_STATE_DIR"] = self.ancien

    def test_service_lance_a_la_main_est_trouve(self):
        processus(self.proc, 4242, "/bin/python3", "/opt/rlq-admin-tools/app-log-live.py", "--daemon")
        processus(self.proc, 4243, "grep", "app-log-live.py")
        trouves = self.module.running_services(self.proc)
        self.assertEqual([(s["pid"], s["script"]) for s in trouves], [(4242, "/opt/rlq-admin-tools/app-log-live.py")])

    def test_version_inconnue_sans_fichier_d_etat(self):
        processus(self.proc, 4242, "/bin/python3", "/opt/rlq-admin-tools/app-log-live.py", "--daemon")
        self.assertIsNone(self.module.running_services(self.proc)[0]["version"])

    def test_version_lue_dans_le_fichier_d_etat_du_meme_pid(self):
        processus(self.proc, 4242, "/bin/python3", "/opt/rlq-admin-tools/app-log-live.py", "--daemon")
        os.makedirs(os.environ["APP_LOG_LIVE_STATE_DIR"], exist_ok=True)
        with open(self.module.service_state_path(), "w", encoding="utf-8") as f:
            json.dump({"pid": 4242, "version": "1.231.20261203.120817"}, f)
        self.assertEqual(self.module.running_services(self.proc)[0]["version"], "1.231.20261203.120817")

    def test_fichier_d_etat_d_un_autre_pid_ignore(self):
        processus(self.proc, 4242, "/bin/python3", "/opt/rlq-admin-tools/app-log-live.py", "--daemon")
        os.makedirs(os.environ["APP_LOG_LIVE_STATE_DIR"], exist_ok=True)
        with open(self.module.service_state_path(), "w", encoding="utf-8") as f:
            json.dump({"pid": 999, "version": "1.231.20261203.120817"}, f)
        self.assertIsNone(self.module.running_services(self.proc)[0]["version"])

    def test_le_service_ecrit_son_pid_et_sa_version(self):
        self.module.write_service_state()
        with open(self.module.service_state_path(), encoding="utf-8") as f:
            etat = json.load(f)
        self.assertEqual(etat["pid"], os.getpid())
        self.assertEqual(etat["version"], self.module.__version__)

    def test_aucun_service_aucune_ligne(self):
        self.assertEqual(self.module.running_services(self.proc), [])

    def test_avis_de_version(self):
        meme = [{"pid": 1, "version": self.module.__version__, "script": "x"}]
        autre = [{"pid": 2, "version": "1.200.20261201.000000", "script": "x"}]
        inconnue = [{"pid": 3, "version": None, "script": "x"}]
        self.assertEqual(self.module.service_versions_notice(meme), [])
        self.assertEqual(len(self.module.service_versions_notice(autre)), 1)
        self.assertIn("1.200.20261201.000000", self.module.service_versions_notice(autre)[0])
        self.assertIn("pid 3", self.module.service_versions_notice(inconnue)[0])


if __name__ == "__main__":
    unittest.main()
