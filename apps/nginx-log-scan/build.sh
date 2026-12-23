#!/usr/bin/env bash
# ========================================================================================================================
# Copyright (C) 2026 Services-Conseils Linux Inc.
# Licence: GNU Affero General Public License, version 3 or later - https://www.gnu.org/licenses/agpl-3.0.html
# ========================================================================================================================
# build.sh: builds apps/nginx-log-scan/bin/nginx-log-scan-ARCH. Needs cargo and gcc only on the machine that builds, never on a server:
# the executable is static (same file for Ubuntu 20.04, Debian 12, Debian 13...) and is kept in the repository.
# SCAN_VERSION: version written in the executable (default: the one of src/VERSION).
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"
arch=$(uname -m)
SCAN_VERSION="${SCAN_VERSION:-$(cat src/VERSION)}"
SCAN_SOURCE=$(cat Cargo.toml src/VERSION src/main.rs | sha256sum | cut -c1-64)
export SCAN_VERSION SCAN_SOURCE
export RUSTFLAGS="-C target-feature=+crt-static --remap-path-prefix=$PWD=."
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cargo test --quiet --offline --target-dir "$work/test"
cargo build --quiet --release --offline --target-dir "$work" --target "$arch-unknown-linux-gnu"
mkdir -p bin
install -m 755 "$work/$arch-unknown-linux-gnu/release/nginx-log-scan" "bin/nginx-log-scan-$arch"
"bin/nginx-log-scan-$arch" --version
