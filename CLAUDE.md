# Conventions utilisateur (à respecter pour tous les programmes)

Ce fichier s'applique à tout programme du dépôt et à tout texte écrit par Claude dans ce dépôt (code, commentaires, messages, CHANGELOG, commits, PR, documentation). Une demande ponctuelle peut déroger à une règle pour un seul changement ; sinon, cette règle s'applique.

## 1. Caractères interdits

Ne jamais écrire, dans les textes produits par Claude (CHANGELOG, commentaires, documentation, messages de commit, descriptions de PR), les caractères typiques des modèles de langage :

- tiret cadratin et tiret demi-cadratin : utiliser `-`. Interdit partout, y compris dans l'affichage des programmes.
- points de suspension en un seul caractère : utiliser `...`
- guillemets typographiques courbes : utiliser `"` et `'`
- flèches : utiliser `->`
- coches, croix et symboles décoratifs : utiliser `[OK]`, `[FAIL]`, `[ATTN]`

Dans l'affichage à l'écran des programmes (sortie utilisateur), les points de suspension, les guillemets courbes, les flèches, les coches et les croix sont permis. Seul le tiret cadratin reste interdit.

Les accents et les guillemets français « » sont permis.

Les programmes existants qui contiennent de tels caractères seront corrigés au fil des changements qui touchent ces zones.

## 2. Langue

- Le code est en anglais : commentaires, noms des programmes, options, arguments, chaînes sources des messages, fichier CHANGELOG et messages de commit.
- Tout texte visible par l'utilisateur est multilingue, principalement en français et en anglais, par les catalogues de traduction (`lang/`) ou par des chaînes bilingues.
- Les commentaires et l'aide en français des programmes existants seront traduits lors des changements qui touchent ces zones.

## 3. Versions

- Format : `MAJEUR.MINEUR.AAAAMMJJ.HHMMSS`, par exemple `4.0.20260819.205129`.
- L'heure est toujours l'heure locale du fuseau `America/Toronto`. Obtenir la valeur avec `TZ=America/Toronto date +%Y%m%d.%H%M%S`, et non avec l'heure UTC de la machine.
- MINEUR : +0.1 pour CHAQUE changement demandé, même petit. Le MAJEUR reste inchangé et le MINEUR repart de 0 quand le MAJEUR change.
- MAJEUR : seulement sur demande explicite, ou en cas de rupture de compatibilité.
- La variable `SCRIPT_VERSION` (Bash) ou `__version__` (Python) est tenue à jour. L'option `--version` l'affiche dynamiquement, jamais une chaîne figée.

## 4. Noms

- Le nom du programme, utilisé pour le fichier de configuration et les chemins, ne contient jamais le numéro de version. Exemple : `nginx-hardening.sh`, et non `nginx-hardening-2.136.sh`.

## 5. Configuration

- Ordre de lecture, le même pour tous les programmes, la dernière source qui définit un réglage l'emporte : variables d'environnement (`LC_ALL`, `LC_MESSAGES`, `LANG`), `/etc/default/app-default.conf`, `/etc/default/PROGRAMME.conf`, `~/.app-default.conf`, `~/.PROGRAMME.conf`, ligne de commande. Fonctions communes : `reading_order()` et `lire()` d'`apps/_config.py`, `config_lire` d'`apps/_i18n.sh` ; `test_config_order.py` le vérifie pour chaque programme.
- `LANG=fr` et `LANGUAGE=fr` sont le même réglage dans un fichier.
- Les options de la ligne de commande sont prioritaires sur les fichiers.
- Au démarrage, le programme indique exactement quels fichiers il lit (ligne « Configuration lue : ... »).
- L'aide ou la documentation résume en une ou deux lignes les options importantes du fichier.

## 6. Options

- Toujours en anglais, triées par ordre alphabétique dans l'aide.
- Affichées en couleur dans l'aide, sauf si la sortie est redirigée.
- Chaque nouvelle option est insérée au bon rang alphabétique dans l'aide.
- Une option qui attend une valeur et ne la reçoit pas est refusée tout de suite, avec un message et le code 2 : `options_values_check OPTIONS... :: "$@"` (`apps/_options.sh`) avant la boucle des options d'un programme Bash. Sinon `shift 2` boucle sans fin (sans `set -e`) ou arrête le programme sans raison ; `test_options.py` essaie chaque option (incident du 2026-12-30, `yunohost-check.sh --list`).
- Dans le même commit qu'une nouvelle option ou une nouvelle clé : les modèles `doc/fr/PROGRAMME.conf.example` et `doc/en/PROGRAMME.conf.example` (clé au rang alphabétique, option dans la liste des options), l'historique (`python3 apps/_config.py --history PROGRAMME`), les complétions (`python3 completions/make-completions.py`) et les traductions (`lang/PROGRAMME.en.po`). Sinon `test_config_defaut`, `test_cles_modeles`, `test_config_commune`, `test_completions` et `test_i18n` échouent (incidents des 2026-12-16 et 2026-12-17).
- Complétion (touche Tab, bash et zsh) : chaque option acceptée par un programme y est proposée, `--help` compris. À chaque option ajoutée, renommée ou retirée, dans le même commit : l'écrire dans `--help`, puis lancer `python3 completions/make-completions.py`. `test_every_accepted_option_is_proposed` compare le code de chaque programme avec les deux fichiers ; seul un ancien nom, ou une option sans effet, va dans sa liste `FORMER_NAMES`. Sur un serveur, `rlq.sh --fetch` (root) renouvelle les fichiers déjà installés (demande du 2026-12-31).
- Options communes : chaque programme d'administration a ces onze options, avec le même sens partout (liste détaillée dans `doc/fr/00-overview.md`, section « Options communes ») : `--changelog`, `--color WHEN`, `-c, --config FICHIER`, `--config-merge`, `-h, --help`, `--lang LANG`, `--menu`, `--report-err`, `--theme N`, `-v, --verbose`, `--version`. Composants partagés : `apps/_color.py` et `apps/_color.sh` (`--color` : toute décision « couleur ou non » passe par eux, jamais par un test direct du terminal), `apps/_theme.py` et `apps/_theme.sh` (`--theme`), `apps/_menu.py` et `apps/_menu.sh` (`--menu`), `apps/_rapport.py` et `apps/_rapport.sh` (`--report-err`), `apps/_verbose.py` (`--verbose` des programmes Python), `apps/_config.py` (`--config-merge`). Un nouveau programme les a dès sa première version ; le test `OptionsCommunes` de `test_conventions.py` le vérifie. Exception : le lanceur de tests `nginx-tools-tests/run-all.sh`.

## 6 bis. Logiciels manquants

- Chaque programme vérifie au démarrage les logiciels dont il se sert, requis ET facultatifs (ex. `curl`, `openssl`, `dig`, `whois`, `qrencode`), par le composant commun `apps/_requis.sh` (`requis_verifier PROGRAMME "COMMANDE:PAQUET:raison fr|reason en" ...`) ou `apps/_requis.py` (programmes Python).
- En root dans un terminal : UNE question `[o/N]` pour tous les paquets manquants, puis `apt-get install -y`. Un refus est retenu 30 jours. Sans terminal ou sans root : une ligne avec la commande exacte, au plus une fois par jour. Le programme continue dans tous les cas.
- Ne jamais installer ainsi l'application elle-même ni un logiciel qui change le comportement du serveur (nginx, fail2ban, PostgreSQL, ipset, pare-feu) : ceux-là restent du ressort de `--update` des programmes de durcissement.
- Un nouvel outil externe utilisé par un programme est ajouté à son appel de `requis_verifier` dans le même changement ; `test_requis.py` vérifie l'appel.

## 7. Options --version et --changelog

- `--version` affiche le nom du programme et sa version, lue depuis la variable de version.
- `--changelog` affiche uniquement la section du programme dans CHANGELOG.md, avec les numéros de version en couleur. Les couleurs sont désactivées si la sortie est redirigée, sauf avec `--color always`. L'interruption d'un tube (`| head`) est gérée sans message d'erreur.

## 8. CHANGELOG.md

- Un seul fichier, une section par programme (`## nom-du-programme`). Dans chaque section, la version la plus récente vient EN PREMIER.
- En-tête de version : `### MAJEUR.MINEUR.AAAAMMJJ.HHMMSS - Titre court`.
- Pour chaque version, dans cet ordre :
  - Titre court du changement
  - Motif de la demande
  - Détail des modifications : fonctions, options, fichiers touchés
  - Bugs corrigés : symptôme, diagnostic, correction (ou « aucun »)
  - Garde-fous et cas limites traités
  - Vérifications effectuées
  - Action requise de l'utilisateur (ou « aucune »)
- L'entrée du CHANGELOG est écrite dans le même commit que le changement.
- Chaque nouvelle version d'un programme a son entrée dans la section `## nom-du-programme`, même quand la suite (`doc/nginx-tools.version`) reçoit aussi une entrée : une entrée dans la seule section de la suite fait échouer `test_changelog_plus_recent_en_premier` (incidents du 2026-12-16 : 2.152 à 2.160 de `nginx-log-audit.sh`).
- Chaque nouveau message en français d'un programme Bash a sa traduction dans `lang/PROGRAMME.en.po` dans le même commit (`test_catalogue_de_chaque_programme_bash`).

## 9. Git, GitHub et Pull requests

- Chaque changement est publié sur GitHub : commit, push, puis PR vers `main`. Un changement = un commit, avec sa version et son entrée du CHANGELOG. Une nouvelle branche et une nouvelle PR, sauf si le programme a déjà une PR ouverte (voir « Une seule PR ouverte par programme »).
- La branche est créée à partir de `main` à jour (`git fetch`, puis branche depuis `origin/main`).
- Pas d'empilement : une PR ne dépend d'aucune autre PR ouverte. Si un changement dépend d'une PR non fusionnée, on attend la fusion ou on demande à l'utilisateur.
- Pas de doublon : avant de créer une PR, vérifier qu'aucune PR ouverte ne porte déjà ce changement. Si elle existe, ne pas en créer une autre : le signaler et demander.
- Une seule PR ouverte par programme. Deux PR ouvertes sur le même programme partent de la même version et modifient les mêmes lignes (version, haut de la section du CHANGELOG, souvent les tests) : la seconde est en conflit dès que la première est fusionnée. Avant de créer une branche, chercher les PR ouvertes qui modifient déjà ce programme (`gh api "repos/OWNER/REPO/pulls?state=open"`, puis `gh api repos/OWNER/REPO/pulls/N/files`). S'il y en a une, ajouter le changement à cette PR : un nouveau commit sur la même branche, MINEUR +0.1 par rapport à la version de la branche, une nouvelle entrée en tête de la section du CHANGELOG. Mettre à jour le titre et la description de la PR pour lister tous ses changements. Exception : l'utilisateur demande une PR séparée.
- Une demande qui touche plusieurs programmes : chaque programme qui a déjà une PR ouverte va dans cette PR ; les autres programmes vont dans une nouvelle PR.
- Au début de chaque travail sur le dépôt, lister les PR ouvertes. Si l'une n'est plus mergeable parce que `main` a changé, la rebaser et la renuméroter avant toute autre chose, puis le signaler à l'utilisateur.
- Avant chaque push, rebaser sur `origin/main`. Si `main` a changé, recalculer le numéro de version (MINEUR +0.1 par rapport à la version actuelle de `main`) et l'entrée du CHANGELOG dans le même commit.
- Pousser une branche rebasée avec `git push --force-with-lease=BRANCHE:SHA_ATTENDU origin BRANCHE`. Ne jamais utiliser `--force` seul.
- Une PR n'est signalée comme prête que si elle est mergeable : `gh api repos/OWNER/REPO/pulls/N --jq .mergeable` doit renvoyer `true`.

### 9 bis. Jamais de commit sur une branche dont la PR est fusionnée ou fermée

Incident du 2026-12-09 : deux commits ont été poussés sur `fix/stats-runner-fichiers-systeme` et `fix/run-all-requis` quelques minutes après la fusion de leur PR (#563, #566). Ils sont restés orphelins sur GitHub, sans PR, en conflit avec `main`.

- Juste AVANT chaque push sur une branche qui existe déjà sur GitHub, vérifier l'état de sa PR, fermées comprises : `gh api "repos/OWNER/REPO/pulls?state=all&head=OWNER:BRANCHE" --jq '.[]|"\(.number) \(.state) \(.merged_at)"'`. Une vérification faite plus tôt dans la session ne compte pas : l'utilisateur fusionne pendant que Claude travaille.
- Si la PR est fusionnée ou fermée : ne rien pousser sur cette branche. Créer une NOUVELLE branche depuis `origin/main` à jour, y rejouer seulement les commits absents de `main` (`git cherry -v origin/main HEAD` : les lignes `+`), recalculer la version et l'entrée du CHANGELOG, puis ouvrir une nouvelle PR.
- Ne jamais réutiliser le nom d'une branche dont la PR est fusionnée ou fermée : pousser sur ce nom recrée une branche orpheline.
- Juste APRÈS chaque push, relire l'état de la PR (`state`, `merged_at`, `mergeable`). Si elle a été fusionnée entre-temps, ou si le push a créé une branche sans PR, le signaler à l'utilisateur dans la même réponse, avec le nom de la branche à supprimer.
- Au début de chaque travail sur le dépôt, en plus des PR ouvertes : signaler les branches sans PR ouverte dont tous les commits sont déjà dans `main` (`git cherry -v origin/main origin/BRANCHE` ne donne que des lignes `-`). Ce sont des restes à supprimer.
- Claude ne peut pas supprimer de branche sur GitHub depuis cette session (le mandataire refuse `git push --delete` et l'API `git/refs`). Il donne la liste des branches à supprimer à l'utilisateur, qui le fait dans GitHub (Branches, icône de corbeille). Réglage conseillé du dépôt : Settings, General, « Automatically delete head branches », pour que la branche disparaisse à la fusion.
- Messages de commit et descriptions de PR : sans les caractères interdits de la section 1, avec les lignes d'attribution demandées par l'environnement (`Co-Authored-By` et `Claude-Session` pour les commits, lien de session pour les PR).
- Donner le lien de chaque PR. Ne jamais fusionner ni approuver une PR : c'est l'utilisateur qui valide.
- Ne pas générer de fichier `.zip` pour livrer un changement.

## 10. Bans et CDN

- Derrière Cloudflare, nginx voit l'adresse du nœud CDN, pas celle du visiteur. Ne jamais bannir une adresse dont le nom DNS ou RDAP désigne un CDN (cloudflare, akamai, fastly, incapsula, imperva, bunnycdn) sans signature d'attaque claire.
- Un bannissement automatique passe par le score de `nginx-log-audit.sh` (seuil 3). Aucun bannissement sans vérification préalable de la liste blanche.
- Toute règle fail2ban a un test dans `nginx-tools-tests/` avant d'être proposée.
- Les bannissements automatiques n'attendent pas les notifications par courriel (`SMTP_HOST` et `NOTIFY_EMAIL_TO` sont facultatifs, règle modifiée le 2026-12-01). Chaque décision automatique est conservée dans l'historique d'alertes : bannissements et levées dans le journal de `nginx-log-audit.sh` (`--ban-history`), bannissements refusés par la porte dans `gate-refusals.tsv`, alertes de `web-monitor.py` dans `alert-history.tsv`. Tous sont affichés par `web-monitor.py --alert-history`.

## 10 bis. Pare-feu de chaque serveur

- L'outil de pare-feu dépend de l'application, et il est écrit dans son profil (clé `FIREWALL_TOOL` d'`apps/*.conf`) : **Odoo = `iptables`** (avec `iptables-persistent`), **BigBlueButton = `ufw`** (géré par son installateur), **YunoHost = `yunohost`** (son propre pare-feu).
- Ne jamais conseiller ni utiliser `ufw` sur un serveur Odoo, ni installer `iptables-persistent` sur BigBlueButton ou YunoHost (`apt` retirerait `ufw`, ou refuserait).
- Un programme lit cette clé, il ne déduit pas l'outil de la présence d'une commande : `ufw` installé mais inactif n'applique aucune règle.

## 11. Tests : le moins de jetons possible

- Pour lancer ou vérifier les tests, déléguer à l'agent `testeur` (`.claude/agents/testeur.md`, Claude Haiku 5.5, effort faible). Il lance `nginx-tools-tests/run-all.sh` (ou seulement les modules nommés) et ne rapporte que le verdict, les échecs et les statistiques. Ne jamais relire toute la sortie de `run-all.sh` dans la conversation principale.
- Pour corriger un échec, travailler dans la conversation principale. Un échec simple et localisé peut être confié à Claude Sonnet 5.5, effort moyen.
- Une seule exécution de `run-all.sh` à la fois sur une machine donnée : chaque exécution supprime les dossiers temporaires `test-rlq-*` créés pendant qu'elle tourne.
- L'utilisateur peut aussi lancer `run-all.sh` lui-même et ne coller que les lignes `[ÉCHEC]` et `FAIL`.
- Avant de lancer `run-all.sh`, vérifier que `shellcheck` est disponible : dans le PATH ou dans `nginx-tools-tests/tools/`. S'il manque, le récupérer depuis le fichier `shellcheck-v0.11.0.linux.x86_64.tar.xz` des fichiers du projet Odoo-NGINX (`project_read`), l'extraire dans un dossier neuf, copier l'exécutable dans `nginx-tools-tests/tools/` et vérifier qu'il répond à `--version`. Un contrôle ShellCheck marqué « [IGNORÉ] » n'est jamais compté comme réussi.

## 12. Dépôts GitHub : où se trouvent les programmes

- Tous les programmes d'administration (`pve-security-audit.py`, `host-perf-audit.py`, `pve-watch.py`, `pve-config-sync.py`, `nginx-log-audit.sh`, `nginx-hardening.sh`, `web-monitor.py`, `zip-versions.py`, etc.) sont dans UN SEUL dépôt : `Rencontres-Linux-au-Quebec/rlq-admin-tools`, branche `main`.
- Les addons Odoo sont dans `Rencontres-Linux-au-Quebec/rlq-odoo-addons`.
- Il n'existe PAS de dépôt séparé par programme : ne jamais deviner un nom de dépôt à partir du nom d'un programme.
- Quand une demande vise un programme, ajouter `rlq-admin-tools` à la session (`add_repo` avec `access=push`), le cloner et lire le code source avant de répondre. Si un programme n'y est pas, lister les dépôts accessibles (`list_repos`) avant de conclure qu'il manque.
- Une pièce jointe qui contient la SORTIE d'un programme n'en est pas le code source : aller chercher le code dans le dépôt.
- Si l'ajout du dépôt est refusé, le dire à l'utilisateur avec le nom exact du dépôt demandé, sans chercher de contournement.
- Ne jamais affirmer qu'un programme ou un dépôt est inaccessible sans avoir appelé `list_repos` puis `add_repo`. Une sortie de test ou un message d'erreur collé (`run-all.sh`, `[ÉCHEC]`, `FAIL:`, `ERROR:`) désigne un programme de ce dépôt : l'ajouter avant toute réponse.
- Ce fichier n'est lu qu'après le clonage du dépôt. Les règles qui doivent s'appliquer dès le début d'une session (comme l'ajout du dépôt) doivent donc aussi figurer dans les instructions du projet claude.ai.
