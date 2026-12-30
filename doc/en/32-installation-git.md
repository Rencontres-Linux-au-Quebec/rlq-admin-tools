# Installation and updates with Git

The programs are published on GitHub, in the `rlq-admin-tools` repository. You install them by copying this repository with **Git** into `/opt/rlq-admin-tools`, and you update them with a single command. There is no more `.zip` archive to download, unpack and copy.

## Before you start

- Git must be installed: `sudo apt-get install -y git`.
- Never edit the files in `/opt/rlq-admin-tools` by hand: an update would put back the published version.
- Your configuration is not in this folder. It stays in `/etc/default/` and in `~/.NOM.conf`, and an update does not touch it.

## First steps with Git

If Git is new to you, the free book *Pro Git* explains the basics in a few chapters: [git-scm.com/book/en/v2](https://git-scm.com/book/en/v2) (chapter "Getting Started").

For this page, three words are enough:

- **clone** (`git clone`): copy a remote repository onto your server;
- **fetch** (`git fetch`, then `git reset --hard origin/main`): make the local copy match the version published on GitHub;
- **status** (`git status`): see whether files of the local copy have been modified.

## First installation (root)

```bash
sudo git clone https://github.com/Rencontres-Linux-au-Quebec/rlq-admin-tools.git /opt/rlq-admin-tools
sudo /opt/rlq-admin-tools/rlq.sh --install
```

The second command adds `/opt/rlq-admin-tools` to the PATH of every user and creates the aliases `rlq_fetch`, `rlq_status` and `rlq_version`. To see them, open a new session, or type `source /etc/profile.d/rlq-admin-tools.sh`. For zsh, which does not read `/etc/profile.d`, it also adds a block to `/etc/zsh/zshrc` (`rlq.sh` 1.31). If zsh is installed later, run it again.

Aliases installed before this version still call `rlq.sh fetch` (without `--`), which works with a warning. Run `sudo /opt/rlq-admin-tools/rlq.sh --install` once to rewrite them with the options (`--fetch`, `--status`, `--version`).

On a Proxmox host, `host-perf-audit.py --repo-init` does these steps; with `--guests`, it does them in the containers and virtual machines too.

## Update

```bash
sudo /opt/rlq-admin-tools/rlq.sh --fetch
```

This brings the copy to the most recent version of `origin/main`. If files were modified in `/opt/rlq-admin-tools`, the update stops and lists them: it does not overwrite them. The `--force` option would discard them; use it only when you know what will be lost.

In a root session, the alias `rlq_fetch` does the same thing. With `sudo`, use the full path: `sudo` does not keep aliases.

## Check the version and the state

```bash
/opt/rlq-admin-tools/rlq.sh --version     # installed commit
/opt/rlq-admin-tools/rlq.sh --status      # branch, last commit, local changes
/opt/rlq-admin-tools/rlq.sh --list        # programs of the repository and their versions
```

## Merge the configuration of every program

After an update, the configuration templates may have changed. `rlq.sh --config-merge` runs `--config-merge` on every program of the repository that handles it (Python and Bash). A program that cannot run on this server (see `rlq.sh --applicable`) and has no configuration yet is left out: no file is created for it. An existing file is always updated:

```bash
sudo /opt/rlq-admin-tools/rlq.sh --config-merge
```

Each program keeps a copy before it writes: `/etc/default/old-cfg/FILE.bak-YYYYMMDD-HHMMSS` for a file of `/etc/default`, next to the file elsewhere (`~/.PROGRAM.conf`, `-c FILE`). The old copies left directly in `/etc/default` by earlier versions are moved to `old-cfg` at the same time; `rlq.sh --move-old-config` does only that. Nothing is ever deleted. A configuration already up to date is not written and not copied. A program that refuses the merge (a wrong value, for example) writes nothing and its problems are shown. The exit code is 0 only when every program merged.

## Change the repository address

If `git -C /opt/rlq-admin-tools remote -v` shows an address other than the GitHub one, correct it, then update:

```bash
sudo git -C /opt/rlq-admin-tools remote set-url origin https://github.com/Rencontres-Linux-au-Quebec/rlq-admin-tools.git
sudo /opt/rlq-admin-tools/rlq.sh --fetch
```

## Tests

```bash
/opt/rlq-admin-tools/nginx-tools-tests/run-all.sh
```

The programs and the tests come from the same repository: they are always at the same version.

## If something goes wrong

- **`git: command not found`**: install Git (`sudo apt-get install -y git`).
- **`exists and is not a git clone`**: the folder `/opt/rlq-admin-tools` already exists but is not a Git clone. Rename it (`sudo mv /opt/rlq-admin-tools /opt/rlq-admin-tools.old`), then repeat the first installation.
- **`REFUSED: local changes`**: files of the repository were modified. Save them elsewhere, or undo the changes with Git, then run `fetch` again.
