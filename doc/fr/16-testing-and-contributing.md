# Tests, traduction et contribution

Cette page s'adresse aux développeurs et aux administrateurs qui modifient les programmes. Elle ne demande aucun droit particulier pour lire, mais lancer les tests sur un vrai serveur demande root.

## Sommaire

- [La suite de tests](#la-suite-de-tests)
- [Règles que la suite impose](#règles-que-la-suite-impose)
- [Pièges déjà rencontrés](#pièges-déjà-rencontrés)
- [Traduction](#traduction)
- [Signaler un problème](#signaler-un-problème)

## La suite de tests

`nginx-tools-tests/run-all.sh` valide toute la suite : présence des fichiers, syntaxe, ShellCheck, ruff, tests unitaires et d'intégration sous chaque awk disponible, limités à l'environnement du serveur (`commun` plus `odoo` ou `bbb`). Un test en échec est relancé seul : échec confirmé (bloquant) ou `[INSTABLE]`.

```bash
nginx-tools-tests/run-all.sh                     # tout, pour ce serveur
nginx-tools-tests/run-all.sh --list              # montre les modules sans les exécuter
nginx-tools-tests/run-all.sh --all-environments  # tous les environnements
python3 -m unittest test_i18n test_anonymiser    # exécution ciblée, depuis le dossier des tests
```

## Règles que la suite impose

- Chaque option longue figure dans `doc/en/NOM.conf.example` et `doc/fr/NOM.conf.example`.
- Les options sont en ordre alphabétique dans l'aide.
- Chaque `test_*.py` déclare `ENVIRONNEMENT = "commun"`, `"odoo"` ou `"bbb"`.
- La première ligne de sortie de chaque programme est `NOM vVERSION`.
- Aucune syntaxe Python plus récente que 3.8.
- Aucun répertoire temporaire oublié.
- **Aucun vrai fichier de configuration n'est modifié** : des sentinelles surveillent `/etc/default` et le dossier personnel.
- Les tests redirigent tous les chemins système vers un dossier temporaire et simulent `ufw`, `iptables`, `nginx` et `systemctl`.

Ne jamais lancer une ancienne suite de tests contre de nouveaux programmes : déployer les deux archives ensemble.

## Pièges déjà rencontrés

- `systemctl is-active` affiche l'état **et** renvoie un code non nul : ne pas écrire `$(... || echo inconnu)`.
- La version de développement de ShellCheck ne signale pas `A && B || C` (SC2015) : un test cherche ce motif. Jamais d'apostrophe dans `${x:+...}` entre guillemets.
- Un test qui charge un programme dans le processus de test lit le vrai `os.environ` et `/proc` : corriger les dépendances à la machine au niveau du processus (`helpers.py`).
- Les adresses de documentation (`192.0.2.x`, `198.51.100.x`, `203.0.113.x`) sont « privées » pour `ipaddress` de Python : utiliser d'autres adresses publiques dans les tests.
- Couper par octets (`cut -c`) coupe un caractère accentué en deux : couper avec Python.
- Les invites Python chargent `readline` ; les invites bash utilisent `read -e`.

## Traduction

Les programmes affichent en anglais ou en français. Le mécanisme est une *post-traduction de la sortie* : `apps/_i18n.py` (Python) et `apps/_i18n.sh` avec `apps/_traduire.py` (bash) remplacent les fragments connus par le texte de `lang/NOM.XX.po` (format PO standard, voir `lang/README.md`).

`test_i18n` examine chaque littéral de chaîne et échoue si un message n'a pas d'entrée dans le catalogue. Pour ajouter une langue : copier un fichier `.po`, traduire les lignes `msgstr`, lancer les tests.

## Signaler un problème

Lancer le programme fautif avec `--report-err` (ajouter `--anonymize` avant de publier) et joindre le rapport à la demande.
