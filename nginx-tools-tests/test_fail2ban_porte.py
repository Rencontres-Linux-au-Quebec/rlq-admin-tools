"""nginx-hardening.sh 2.128 : aucune jail fail2ban ne bannit directement.

Chaque bannissement demandé par une jail (nginx-blocked-probes, nginx-catchall) passe par l'action nginx-gate-ban,
qui appelle nginx-log-audit.sh --ban (enquete, score >= 3, liste blanche, relais CDN). 2.133 (regle du projet changee le
2026-12-01) : plus besoin des notifications courriel ; chaque bannissement est consigne dans bans.tsv (--ban-history), chaque
refus de la porte dans gate-refusals.tsv, et les deux sont montres par web-monitor.py --alert-history.

Limite : pas de pare-feu reel ici. Les tests lisent le code et executent la generation de l'action (sans root).
"""
import os
import re
import subprocess
import unittest

RACINE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ENVIRONNEMENT = "commun"   # tous les serveurs (Odoo et BigBlueButton)


def lire(chemin):
    with open(os.path.join(RACINE, chemin), encoding="utf-8") as f:
        return f.read()


def fonction(s, nom):
    """Corps d'une fonction shell « nom() { ... } » (de la ligne d'en-tête à l'accolade fermante en début de ligne)."""
    debut = s.index(nom + "() {")
    fin = s.index("\n}\n", debut)
    return s[debut:fin + 3]


def generer_action():
    """Execute action_nginx_gate_ban de nginx-hardening.sh (sans rien installer)."""
    script = fonction(lire("nginx-hardening.sh"), "action_nginx_gate_ban")
    return subprocess.run(["bash", "-c", script + "\naction_nginx_gate_ban"],
                          capture_output=True, text=True, cwd=RACINE, check=True).stdout


class PorteFail2ban(unittest.TestCase):
    def test_jail_blocked_probes_passe_par_la_porte(self):
        """La jail generee ne bannit plus avec iptables-multiport : elle utilise l'action nginx-gate-ban."""
        jail = fonction(lire("nginx-hardening.sh"), "jail_blocked_probes")
        self.assertIn("action   = nginx-gate-ban[name=nginx-blocked-probes]", jail)
        self.assertNotIn("iptables-multiport", jail)

    def test_fichier_depot_identique_a_la_generation(self):
        """nginx/fail2ban/nginx-blocked-probes.jail.conf = jail_blocked_probes (les deux chemins d'installation)."""
        jail = fonction(lire("nginx-hardening.sh"), "jail_blocked_probes")
        # Texte du heredoc : entre la ligne « cat <<'EOF' » et la ligne « EOF ».
        corps = jail.split("cat <<'EOF'\n", 1)[1].split("\nEOF\n", 1)[0]
        self.assertEqual(lire("nginx/fail2ban/nginx-blocked-probes.jail.conf").strip(), corps.strip())

    def test_jail_catchall_passe_par_la_porte(self):
        """La jail catch-all du depot passe aussi par la porte, jamais par iptables direct."""
        jail = lire("nginx/fail2ban/nginx-catchall.jail.conf")
        self.assertIn("action   = nginx-gate-ban[name=nginx-catchall]", jail)
        self.assertNotIn("iptables-multiport", jail)

    def test_action_appelle_la_porte_avec_duree_de_la_jail(self):
        """L'action appelle nginx-log-audit.sh --ban avec --ban-days 1 (duree de la jail), avec ou sans SMTP (2.133), et le HOME de root
        (fail2ban n'en donne pas : bans.tsv irait dans /.local/state, invisible de --ban-history)."""
        action = generer_action()
        self.assertRegex(action, r'actionban = HOME="[^"]+" NGINX_TOOLS_LOCK_WAIT=150 ".*nginx-log-audit\.sh" --ban <ip> --yes --no-prompt --ban-days 1')
        self.assertIn("--reason \"fail2ban <name>\"", action)
        self.assertNotIn("actionban = logger", action)

    def test_action_timeout_longer_than_the_lock_wait(self):
        """2.156: 60 s (default of fail2ban) killed the gate on 2026-12-08; timeout is an [Init] option, with time left after the lock."""
        action = generer_action()
        init = action.split("[Init]\n", 1)[1]
        timeout = int(re.search(r"^timeout = (\d+)$", init, re.M).group(1))
        wait = int(re.search(r"NGINX_TOOLS_LOCK_WAIT=(\d+)", action).group(1))
        self.assertGreaterEqual(timeout - wait, 150)

    def test_nouvelles_jails_passent_par_la_porte(self):
        """2.133 : odoo-account-forms et odoo-facet-sweep passent par la porte et sont installees par nginx-hardening.sh."""
        s = lire("nginx-hardening.sh")
        for nom in ("odoo-account-forms", "odoo-facet-sweep"):
            with self.subTest(jail=nom):
                jail = lire(f"nginx/fail2ban/{nom}.jail.conf")
                self.assertIn(f"action   = nginx-gate-ban[name={nom}]", jail)
                self.assertNotIn("iptables", jail)
                self.assertIn(f"installer_jail_copie {nom} ", s)
                self.assertIn(f"fail2ban/{nom}.filter.conf fail2ban/{nom}.jail.conf", s)

    def test_refus_de_la_porte_consignes(self):
        """2.102 (nginx-log-audit.sh) : un bannissement automatique refuse par la porte est consigne dans gate-refusals.tsv."""
        s = lire("nginx-log-audit.sh")
        self.assertIn('GATE_REFUSALS_LOG="$(dirname "$BAN_LOG")/gate-refusals.tsv"', s)
        self.assertEqual(s.count("note_gate_refusal \"$BAN_IP\""), 5)      # protected address, score below the threshold, shared ban (2.201), CDN (2.203), repeated refusal (2.204)

    def test_jail_copie_remplacee_si_differente(self):
        """Un serveur installe avant 2.128 (jail differente du depot) est migre par --update, pas seulement installe."""
        s = lire("nginx-hardening.sh")
        self.assertIn('cmp -s "$F2B_SRC_DIR/$nom.jail.conf" "$jail"', s)
        self.assertIn('F2B_ACTION_FILE="/etc/fail2ban/action.d/nginx-gate-ban.conf"', s)

    def test_porte_existe_et_expose_les_options(self):
        """Les options utilisees par l'action existent dans nginx-log-audit.sh."""
        audit = lire("nginx-log-audit.sh")
        for option in ("--ban)", "--yes)", "--no-prompt)", "--ban-days)", "--reason)"):
            self.assertIn(option, audit, option)


if __name__ == "__main__":
    unittest.main()
