# honeypot-sensor.py - qui se connecte là où personne n'a rien à faire

Ouvre des ports pièges (SSH, web, bases de données, Odoo, courriel) sur une machine virtuelle qui ne sert à rien d'autre, et note l'adresse, le port et les premiers octets reçus. Donne un rapport et une liste d'adresses. **Ne bannit personne.**

> **Droits** : root pour installer le service et lire le rapport. Le service tourne sans root et refuse de démarrer en root.

## Sommaire

- [Préparer la machine virtuelle](#préparer-la-machine-virtuelle)
- [Pour commencer](#pour-commencer)
- [Choisir les services](#choisir-les-services)
- [Lire le rapport](#lire-le-rapport)
- [Envoyer les lignes à un collecteur](#envoyer-les-lignes-à-un-collecteur)
- [Configuration](#configuration)
- [Limites](#limites)
- [Toutes les options](#toutes-les-options)

## Préparer la machine virtuelle

Une vraie VM, pas un conteneur LXC : un conteneur partage le noyau de l'hôte. À faire **avant** d'ouvrir les ports :

1. **Réseau** : adresse publique dédiée, aucun accès au réseau des autres serveurs ni à l'interface de l'hôte Proxmox (8006, 22).
2. **Pare-feu de Proxmox** sur la carte réseau de la VM (root de la VM ne peut pas le désactiver). Entrée : les ports du capteur. Sortie : tout refusé, sauf le DNS, les mises à jour de Debian, Tailscale et le collecteur.
3. **Tailscale** : étiquette dédiée (ex. `tag:honeypot`). Les règles d'accès permettent à l'administrateur de joindre la VM, et à la VM de joindre seulement le collecteur.
4. **Le vrai SSH** sur l'adresse Tailscale seulement, dans `/etc/ssh/sshd_config.d/honeypot.conf` :

   ```text
   ListenAddress 100.x.y.z
   PermitRootLogin no
   PasswordAuthentication no
   KbdInteractiveAuthentication no
   ```

   Au démarrage, sshd peut partir avant Tailscale et ne pas trouver son adresse. Pour l'éviter : `net.ipv4.ip_nonlocal_bind=1` dans `/etc/sysctl.d/60-honeypot.conf`. Garder la console de Proxmox ouverte pendant l'essai.
5. **Aucun secret** : pas de clé SSH ni de mot de passe d'un autre serveur, aucun dossier partagé avec l'hôte.

## Pour commencer

```bash
echo 'LISTEN=203.0.113.5' | sudo tee -a /etc/default/honeypot-sensor.conf   # adresse publique de la VM
sudo honeypot-sensor.py --install-service   # une seule fois : écoute dès maintenant et à chaque démarrage
sudo honeypot-sensor.py                     # rapport de la dernière journée
sudo honeypot-sensor.py --days 7 --list     # une adresse par ligne, pour un autre programme
```

Sans `LISTEN`, le capteur demande toutes les adresses, et le port 22 est déjà pris par le vrai sshd : `--install-service` le dit, et les autres ports fonctionnent.

Le service a son propre compte temporaire (`DynamicUser`), un seul droit (ouvrir les ports sous 1024) et n'écrit que dans `/var/lib/honeypot-sensor`. Une bannière fixe est envoyée pour les services où le serveur parle en premier (SSH, FTP, SMTP...) ; ailleurs, rien n'est répondu.

## Choisir les services

```bash
honeypot-sensor.py --services        # chaque service, sa clé, ses ports, ouvert ou non
```

Chaque service a sa clé dans `/etc/default/honeypot-sensor.conf` : `yes` (ports habituels), `no`, ou d'autres numéros.

```text
LISTEN_FTP=no
LISTEN_ORACLE=yes
LISTEN_SSH=22,2200
LISTEN_OTHER=7777
```

Ouverts par défaut, comme sur nos serveurs : FTP, SSH, SMTP, HTTP, HTTPS, IMAPS, MySQL, TURN, PostgreSQL, XMPP, Redis, Proxmox et Odoo. Les autres (Windows, Oracle, etc.) sont dans le fichier, à `no`. Après un changement : `sudo systemctl restart honeypot-sensor`, et ouvrir le même port dans le pare-feu de Proxmox.

Un fichier créé par la version 1.0 n'a pas ces clés (les services par défaut sont ouverts quand même) : `sudo honeypot-sensor.py --config-merge` les ajoute. Si `PORTS` a une valeur, seuls ses ports sont ouverts.

Sur les ports 80 et 443, le capteur remplace nginx : il note le début de la requête (sur 443, chiffrée, donc illisible). Pour garder nginx sur la VM : `LISTEN_HTTP=no` et `LISTEN_HTTPS=no`.

## Lire le rapport

Les adresses vues sur le plus de ports viennent en premier (en rouge à partir de deux). Les adresses non publiques (Tailscale, réseau local) et celles de la liste blanche commune (`nginx-tools-white-list.conf`) sont en gris, et absentes de `--list`.

Une connexion n'est notée qu'une fois établie : son adresse ne peut pas être falsifiée. Elle n'est pas une preuve d'attaque pour autant : des robots de recherche (Shodan, Censys) passent aussi. Un bannissement passe donc toujours par le score de [nginx-log-audit.sh](02-nginx-log-audit.md) et par la liste blanche de chaque serveur.

Code de sortie : 0 ; 1 quand le capteur est arrêté ; 2 pour une erreur. `--list` : 0 même si le capteur est arrêté.

## Envoyer les lignes à un collecteur

Chaque connexion est aussi écrite dans le journal de systemd, en JSON. Avec rsyslog, dans `/etc/rsyslog.d/30-honeypot.conf` (adresse Tailscale du collecteur) :

```text
if $programname == "honeypot-sensor" then {
    action(type="omfwd" target="100.x.y.z" port="514" protocol="tcp" queue.type="LinkedList" queue.size="10000" action.resumeRetryCount="-1")
}
```

## Configuration

`/etc/default/honeypot-sensor.conf`, puis `~/.honeypot-sensor.conf`. Clés importantes : `LISTEN` (adresse publique), `LISTEN_...` (services ouverts). Après un changement : `systemctl restart honeypot-sensor`. Historique : `/var/lib/honeypot-sensor/hits-AAAA-MM-JJ.jsonl`, gardé 90 jours (`KEEP_DAYS`).

## Limites

- 500 connexions en même temps, 10 par adresse : au-delà, elles sont notées et fermées aussitôt.
- 60 lignes par adresse et par heure, puis un total par port. Un fichier de 200 Mo par jour au plus.
- Les premiers octets peuvent contenir un mot de passe essayé par un robot : l'historique n'est lisible que par root.
- TCP seulement : l'adresse d'un paquet UDP peut être falsifiée.

## Toutes les options

<!-- AIDE:DEBUT -->
```text
usage : honeypot-sensor.py [--anonymize] [--changelog] [--color WHEN] [-c FILE] [--config-merge]
                          [--days N] [-h] [--install-service] [--json] [--keep-days N]
                          [--lang LANG] [--list] [--listen ADDRESSES] [--menu] [--ports PORTS]
                          [--record] [--report-err] [--services] [--theme N] [--uninstall-service]
                          [-v] [--version]

Note qui se connecte à des ports où personne n'a rien à faire (SSH, bases de données, Odoo, bureau
à distance) sur une machine virtuelle qui ne sert à rien d'autre, et donne le rapport et la liste
de ces adresses. Ne bannit personne.

options :
  --anonymize          Anonymise ce qui est affiché (adresses IP, courriels, identifiants, jetons)
                       par des pseudonymes stables ; clé ANONYMIZE
  --changelog          Afficher le journal des modifications
  --color WHEN         Couleurs : auto = sur un terminal seulement (défaut) ; always = aussi dans
                       un tube ou un fichier (--color always | less -R) ; never = aucune (COLOR
                       dans le fichier de configuration ou dans app-default.conf)
  -c, --config FILE    Fichier de configuration à lire SEUL (sinon : /etc/default/honeypot-
                       sensor.conf, puis le fichier personnel .honeypot-sensor.conf ; clés COLOR,
                       DAYS, KEEP_DAYS, LANGUAGE, LISTEN, LISTEN_..., PORTS, THEME, VERBOSE)
  --config-merge       Réécrire le fichier de configuration d'après la NOUVELLE configuration par
                       défaut (exemple de la langue actuelle), en gardant les valeurs du fichier
                       lu jusqu'ici ; l'ancien fichier est d'abord copié en FICHIER.bak-AAAAMMJJ-
                       HHMMSS (avec -c : ce fichier seulement). Puis quitter
  --days N             Période du rapport en jours, de 1 à 366 (défaut : 1) ; clé DAYS
  -h, --help           affiche cette aide et quitte
  --install-service    Installer et démarrer le service qui écoute (--record), aussi à chaque
                       démarrage de la machine (root)
  --json               Afficher le rapport en JSON avec toutes les adresses (pour un autre
                       programme), puis quitter
  --keep-days N        Jours d'historique gardés par --record (1 à 3660, défaut : 90) ; clé
                       KEEP_DAYS
  --lang LANG          Langue d'affichage : en ou fr (défaut : selon LC_ALL / LC_MESSAGES / LANG)
  --list               Afficher une adresse par ligne (adresse, connexions, ports, première et
                       dernière fois), sans celles de la liste blanche, puis quitter
  --listen ADDRESSES   Adresses d'écoute, séparées par des virgules (défaut : 0.0.0.0, toutes les
                       adresses IPv4 ; mieux : l'adresse publique de la machine) ; clé LISTEN
  --menu               menu interactif des opérations courantes (dialog si installé ; terminal
                       requis)
  --ports PORTS        Ouvrir SEULEMENT ces ports, séparés par des virgules, au lieu des services
                       choisis par les clés LISTEN_... ; clé PORTS
  --record             Écouter et noter les connexions jusqu'à l'arrêt (ce que lance le service ;
                       jamais en root)
  --report-err         Afficher à la fin un rapport d'erreurs à copier-coller (programme, version,
                       serveur, échecs, avertissements)
  --services           Afficher chaque service connu, sa clé, ses ports, et s'il est ouvert, puis
                       quitter
  --theme N            Thème de couleurs : 0 = les couleurs du terminal (défaut) ; 1 = fond sombre
                       ; 2 = fond clair ; 3 = fond sombre, contraste élevé ; 4 = fond clair,
                       contraste élevé (THEME dans le fichier de configuration ou dans app-
                       default.conf)
  --uninstall-service  Arrêter et retirer le service ; l'historique est gardé (root)
  -v, --verbose        Afficher chaque commande lancée
  --version            affiche la version et quitte
```
<!-- AIDE:FIN -->
