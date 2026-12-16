#!/usr/bin/env bash
# GitHub's Ubuntu runners normally include the entire native toolchain.
set -euo pipefail
if command -v cmake >/dev/null && command -v make >/dev/null &&
   command -v gcc >/dev/null && command -v g++ >/dev/null; then
    exit 0
fi

# Scope the fallback to Ubuntu. Unrelated third-party feeds on the image
# can be unavailable even when all required packages are available.
sources=/etc/apt/sources.list.d/ubuntu.sources
if [[ ! -s "$sources" ]]; then
    sources=/etc/apt/sources.list
fi
apt=(apt-get -o "Dir::Etc::sourcelist=$sources" -o "Dir::Etc::sourceparts=-" -o Acquire::Retries=3)
if (( EUID != 0 )); then
    apt=(sudo "${apt[@]}")
fi
"${apt[@]}" update
"${apt[@]}" install -y --no-install-recommends cmake build-essential
