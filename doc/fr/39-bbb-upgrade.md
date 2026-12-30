# Mettre à jour BigBlueButton

En bref : **`nginx-hardening.sh --update` n'est plus obligatoire après `bbb-install.sh`**. Depuis la version 2.186, BigBlueButton (BBB) remet lui-même notre seul réglage écrit dans un de ses fichiers. Il suffit de vérifier avec `rlq.sh --first-setup --check`, qui dit s'il reste quelque chose à refaire.

## Procédure

À faire en root, sans réunion en cours : l'installateur redémarre BBB.

1. **Y a-t-il du nouveau ?** Si rien ne s'affiche, les paquets de BBB sont à jour et `bbb-install.sh` n'apporte rien (sauf une nouvelle image de Greenlight, que cette commande ne vérifie pas).

    ```bash
    apt update && apt list --upgradable 2>/dev/null | grep -i bbb
    ```

2. **Avant** : enregistrer l'état de référence (versions et empreinte des fichiers). Si cette étape est oubliée, la comparaison se fait avec le dernier `--update`.

    ```bash
    /opt/rlq-admin-tools/nginx-hardening.sh --update
    ```

3. **Mettre à jour BBB**, dans la même série : `apt upgrade`, ou `bbb-install.sh` avec les mêmes arguments qu'à l'installation (`-v jammy-300` pour 3.0, `-v focal-270` pour 2.7). Passer de 2.7 à 3.0 demande une autre version d'Ubuntu : c'est une nouvelle installation.

4. **Après** : vérifier.

    ```bash
    /opt/rlq-admin-tools/rlq.sh --first-setup --check
    ```

    Si l'étape nginx est `[ATTN]` (fichiers de nginx changés, par exemple par une nouvelle version de BBB), lancer `nginx-hardening.sh --update` : il montre ce que BBB a changé, puis vérifie nginx, l'API, le client HTML5, l'accueil et `bbb-conf --check`.

5. **Keycloak non configuré** : avec l'option `-k`, l'installateur le recrée et le démarre à chaque passage. Sans configuration, il peut redémarrer en boucle.

    ```bash
    docker update --restart=no keycloak
    docker stop keycloak
    ```

6. **Faire une réunion d'essai** : micro, caméra et partage d'écran. Aucun programme ne peut le vérifier à notre place.

`system-hardening.sh --update` n'est pas nécessaire après une mise à jour de BBB.

## Ce que l'installateur garde ou efface

| Réglage | Fichier | Après `bbb-install.sh` |
|---|---|---|
| Règles de sécurité (fichiers cachés, PHP, WordPress refusés) | `/etc/bigbluebutton/nginx/zz-nginx-hardening-security.nginx` | **Gardé** : fichier à nous, inclus par BBB |
| Bannissement des sondes | `/etc/fail2ban/jail.d/` et `filter.d/` | **Gardé** |
| Rotation des journaux de nginx | `/etc/logrotate.d/nginx` | **Gardé** : fichier du paquet nginx, vérifié à chaque passage |
| Journal d'accès écrit par blocs (`combined buffer=64k flush=10s`) | `/etc/nginx/sites-available/bigbluebutton` | **Effacé, puis remis seul** : bloc dans `/etc/bigbluebutton/bbb-conf/apply-config.sh`, que l'installateur garde et exécute |
| HSTS ajouté à la main | `/etc/haproxy/haproxy.cfg` | **Effacé**, à remettre à la main seulement si l'étape 10 le dit absent |

Oublier l'étape 4 n'ouvre pas de faille : les règles de sécurité et les bannissements restent en place. Pour voir que le journal est bien écrit par blocs : `grep access_log /etc/nginx/sites-available/bigbluebutton` doit montrer `buffer=`. Si le bloc n'est pas dans `apply-config.sh`, un seul `--update` l'y met.

## Pourquoi ce réglage n'est pas dans un fichier à nous

Le journal d'accès est déclaré par BBB, dans son propre bloc `server`. nginx ne permet pas de remplacer une directive `access_log` depuis un autre fichier au même niveau : une deuxième directive s'ajoute à la première. Chaque requête serait alors écrite deux fois. Il faut donc modifier la ligne de BBB, et la remettre après chaque installation : le bloc d'`apply-config.sh` le fait.

## HSTS

L'étape 10 de `nginx-hardening.sh` interroge vraiment le site. Si elle affiche `[OK] HSTS présent`, l'avertissement « HSTS absent de HAProxy » est sans conséquence : l'en-tête vient d'ailleurs, par exemple de Greenlight. Dans ce cas, ne pas ajouter de ligne HSTS dans HAProxy : elle remplacerait l'en-tête actuel, et une durée plus courte affaiblirait la protection.

## Messages sans gravité de l'installateur

- `ERROR: database "keycloakdb" already exists` : la base existe depuis une installation précédente.
- `-w is deprecated` : l'option peut être retirée, le pare-feu est installé par défaut.

## Si quelque chose ne fonctionne plus

Pour savoir si nos règles sont en cause, les retirer un instant :

```bash
mv /etc/bigbluebutton/nginx/zz-nginx-hardening-security.nginx /root/
nginx -t && systemctl reload nginx
```

Refaire l'essai, puis les remettre avec `nginx-hardening.sh --update`. Pour demander de l'aide, joindre le résultat de `nginx-hardening.sh --update --report-err`.

Si `--update` annonce « Instantané ... ignoré : il décrit d'autres emplacements de fichiers », il n'y a rien à faire : cet instantané est remplacé par le passage en cours.
