"""nginx-log-audit.sh 2.69 : aucun bannissement sans verification. --yes ne saute jamais l'enquete ni le verdict ;
--ban-sqli n'accepte pas --yes et ne bannit plus en lot.

Limite : les tests lisent le code (pas de pare-feu reel dans l'environnement de test). Le test fonctionnel du garde-fou
(refus sans preuve, meme avec --yes) a ete fait avec un faux iptables ; le chemin « exception BANNIR » exige un terminal.
"""
ENVIRONNEMENT = "commun"   # tous les serveurs (Odoo et BigBlueButton)
import os
import unittest

RACINE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def script():
    with open(os.path.join(RACINE, "nginx-log-audit.sh"), encoding="utf-8") as f:
        return f.read()


def bloc_ban(s):
    debut = s.index('if [[ -n "$BAN_IP" ]]; then')
    fin = s.index("\nfi\n", debut)
    return s[debut:fin]


class BanGate(unittest.TestCase):
    def test_preuves_toujours_verifiees(self):
        """preuves_ip et l'enquete ne sont plus sautees par --yes."""
        b = bloc_ban(script())
        self.assertIn('    preuves_ip "$BAN_IP"', b)
        self.assertNotIn('[[ "$ASSUME_YES" != "1" ]] && preuves_ip', b)
        self.assertNotIn('if [[ "$ASSUME_YES" != "1" ]]; then\n        echo "Enquête détaillée', b)

    def test_refus_si_verdict_non_justifie(self):
        """Sans verdict « justifie », le programme refuse (exit 1) si aucune exception n'est possible."""
        b = bloc_ban(script())
        self.assertIn('if [[ "$BAN_RECOMMANDE" != "1" ]]; then', b)            # 2.70: l'enquête (score 3/7) est obligatoire
        self.assertNotIn('"$PREUVES_VERDICT" != "justifie"', b)                 # 2.70: les seules preuves ne suffisent plus
        self.assertIn('grep_q "Score [0-9]/7 : bannissement recommandé"', b)
        self.assertRegex(b, r'Refusé\. Pour une exception[^\n]*\n\s*exit 1')

    def test_exception_exige_raison_terminal_et_mot_BANNIR(self):
        b = bloc_ban(script())
        self.assertIn('if [[ -z "$BAN_REASON" ]]; then', b)
        self.assertIn('if [[ ! -t 0 ]]; then', b)
        self.assertIn('if [[ "$confirmation_exception" != "BANNIR" ]]; then', b)
        self.assertIn('BAN_OVERRIDE=1', b)
        self.assertIn('[[ "$BAN_OVERRIDE" == "1" ]] && BAN_REASON="EXCEPTION', script())

    def test_yes_ne_contourne_pas_la_confirmation_d_exception(self):
        """Avec une exception, la question « Confirmer [o/N] » n'est pas reposee : la saisie de BANNIR la remplace."""
        self.assertIn('if [[ "$ASSUME_YES" != "1" && "$BAN_OVERRIDE" != "1" ]]; then', bloc_ban(script()))

    def test_verdict_des_preuves_inclut_les_injections_sql(self):
        """Une injection SQL dans le journal du site est une preuve pour le bannissement."""
        s = script()
        self.assertIn('n_sqli=$(printf \'%s\\n\' "$site" | grep -Eic -- "$SQLI_RE" || true)', s)
        self.assertRegex(s, r'\(\( n_sqli > 0 \)\) && pour\+=')

    def test_ban_sqli_sans_yes_ni_question_en_lot(self):
        s = script()
        self.assertNotIn('Bannir ces adresses au pare-feu ?', s)
        self.assertIn("n'accepte pas --yes", s)
        self.assertIn('"$SELF_PATH" --ban "$ip" --reason "$why"', s)
        self.assertNotIn('--ban "$ip" --yes --reason "$why"', s)

    def test_recidive_jamais_une_preuve_a_elle_seule(self):
        s = script()
        self.assertIn('faible+=("récidive', s)
        self.assertNotIn('pour+=("récidive', s)

    def test_php_seulement_pages_php_reelles(self):
        self.assertIn(r'\.php([?]|$)', script())
        ligne = [l for l in script().splitlines() if 'n_sens=$(' in l]
        self.assertEqual(len(ligne), 1)
        self.assertNotIn(r'|\.php|', ligne[0])                                 # 2.70: md5.php3 n'est plus une tentative sensible

    def test_recidivistes_jamais_bannis_sans_enquete(self):
        """2.71 : la section récidivistes n'appelle plus confirm_and_ban ; elle lance l'enquête et ne propose --ban que si elle recommande."""
        s = script()
        bloc = s[s.index("if (( ${#RECIDIVIST_ORDER[@]} > 0 )); then"):]
        bloc = bloc[:bloc.index("# --- Liste communautaire")] if "# --- Liste communautaire" in bloc else bloc[:3000]
        self.assertNotIn('confirm_and_ban "$rip"', bloc)
        self.assertIn('--investigate "$rip" --no-prompt', bloc)
        self.assertIn('grep_q "Score [0-9]/7 : bannissement recommandé"', bloc)

    def test_version_dynamique(self):
        # 2.103 : numero de version non fige (l'ancienne valeur 2.91 etait perimee depuis plusieurs versions)
        self.assertRegex(script(), r'readonly SCRIPT_VERSION="2\.\d+\.\d{8}\.\d{6}"')

    def test_echecs_odoo_visibles_sans_bannissement(self):
        """2.103 : les échecs de connexion à Odoo sont lus par compte dans --investigate (information seulement :
        le jail odoo-auth est désactivé, aucun bannissement automatique ; le score de l'enquête décide)."""
        s = script()
        self.assertIn("charger_echecs()", s)
        self.assertIn("echecs_odoo()", s)
        self.assertIn('-g "Login failed for"', s)
        self.assertIn("4b) 2.103", s)
        self.assertIn("seul le score de l'enquête décide", s)

    def test_adresse_deja_bloquee_non_refusee(self):
        """2.113: an address already in iptables is not refused by the gate (the investigation has no 'recommandé' line then)."""
        b = bloc_ban(script())
        self.assertIn('iptables -C INPUT -s "$BAN_IP" -j DROP', b)
        self.assertLess(b.index('iptables -C INPUT -s "$BAN_IP" -j DROP'), b.index("LES PREUVES NE JUSTIFIENT PAS"))
        self.assertLess(b.index('déjà banni (iptables)'), b.index("LES PREUVES NE JUSTIFIENT PAS"))

    def test_message_refus_affiche_le_score_de_l_enquete(self):
        """2.113: the refusal shows the investigation's score, not a fixed 'below 3/7' (5/7 was shown with that text)."""
        b = bloc_ban(script())
        self.assertNotIn("score inférieur à 3/7", b)
        self.assertIn("grep -oE 'Score [0-9]/7'", b)


if __name__ == "__main__":
    unittest.main()


class ListeBlancheExplicite(unittest.TestCase):
    """2.151 : le bannissement manuel affiche toujours le resultat de la liste blanche, meme quand rien ne correspond."""

    def test_ligne_aucune_correspondance_dans_le_bannissement(self):
        b = bloc_ban(script())
        self.assertIn('if [[ -z "$BAN_PROTECTED_WARNING" ]]; then', b)
        self.assertIn("Liste blanche : aucune correspondance", b)

    def test_ligne_placee_apres_la_verification_protegee(self):
        b = bloc_ban(script())
        self.assertLess(b.index('BAN_PROTECTED_WARNING="$prot_reason"'), b.index("Liste blanche : aucune correspondance"))

