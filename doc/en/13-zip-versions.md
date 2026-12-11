# zip-versions.py - versions inside release archives

Reads `.zip` archives **without extracting them** and reports the versions of the programs, configuration and Odoo modules they hold (`__version__`, `SCRIPT_VERSION`, `VERSION`, module manifests, changelogs), designates the **most recent archive of each type**, and checks that an archive's *name* and *content* agree on MAJOR.MINOR (e.g. `nginx-tools.1.111.zip` <-> `doc/nginx-tools.version`; test archive <-> `run-all.sh`).

```bash
zip-versions.py ~/Downloads                   # section "ARCHIVES TO ATTACH"
zip-versions.py --installed /opt/rlq-admin-tools --nginx-dir /etc/nginx   # compare with what is installed
```

Archive naming: program name, then `MAJOR.MINOR` without the date (`nginx-tools.1.111.zip`, `nginx-tools-tests.1.170.zip`, `rlq_survey_report.18.0.1.107.0.zip`); the top-level folder inside has **no version** (`nginx-tools/`). A generic name such as `tests.zip` would overwrite other programs' `tests/` folder.

## Options
<!-- AIDE:DEBUT -->
```text
usage: zip-versions.py [--anonymize] [--changelog] [-c FILE] [--config-merge] [-h]
                       [--installed [DIR]] [--lang LANG] [--menu] [--nginx-dir DIR] [--report-err]
                       [--theme N] [-v] [--version]
                       [ZIP_OR_DIR ...]

Versions of the programs and configuration held in the project archives (without extracting them);
designates the most recent archive of each type, to attach to the discussion.

positional arguments:
  ZIP_OR_DIR         zip archives, or directories whose zips are examined (default: current
                     directory)

options:
  --anonymize        Anonymizes what is displayed (IP addresses, emails, identifiers, tokens) with
                     stable pseudonyms; key ANONYMIZE
  --changelog        Show the change log
  -c, --config FILE  Configuration file to read ALONE (otherwise: /etc/default/zip-versions.conf,
                     then the personal file .zip-versions.conf; options in UPPERCASE: INSTALLED,
                     LANGUAGE, NGINX_DIR)
  --config-merge     Rewrite the configuration file from the NEW default configuration (example of
                     the current language), keeping the values set in the file read until now; the
                     old file is copied first to FILE.bak-YYYYMMDD-HHMMSS (with -c: that file
                     only). Then exit
  -h, --help         show this help message and exit
  --installed [DIR]  Also compare with the installation: programs of DIR (default: /root/scripts),
                     configuration of --nginx-dir
  --lang LANG        Display language: en or fr (default: from LC_ALL / LC_MESSAGES / LANG)
  --menu             interactive menu of the common operations (dialog if installed; terminal
                     required)
  --nginx-dir DIR    With --installed: deployed nginx configuration (default: /etc/nginx)
  --report-err       Print at the end an error report to copy and paste (program, version, server,
                     failures, warnings)
  --theme N          Color theme: 0 = the colors of the terminal (default); 1 = dark background; 2
                     = light background; 3 = dark background, high contrast; 4 = light background,
                     high contrast (THEME in the configuration file or in app-default.conf)
  -v, --verbose      Show each external command run and each web request (on the error output)
  --version          show program's version number and exit
```
<!-- AIDE:FIN -->
