#!/usr/bin/env bash
set -euo pipefail

if [ "$#" -ne 2 ]; then
  echo "usage: $0 <version> <SHA256SUMS.txt>" >&2
  exit 1
fi

VERSION="${1#v}"
SUMS_FILE="$2"
REPO="machineyearningengineer/latch"

sha_for() {
  local archive="$1"
  local digest
  digest=$(awk -v f="$archive" '$2 == f || $2 == "*"f { print $1 }' "$SUMS_FILE")
  if [ -z "$digest" ]; then
    echo "missing checksum for $archive in $SUMS_FILE" >&2
    exit 1
  fi
  printf '%s' "$digest"
}

SHA_DARWIN_ARM64=$(sha_for "latch-aarch64-apple-darwin.tar.gz")
SHA_DARWIN_X64=$(sha_for "latch-x86_64-apple-darwin.tar.gz")
SHA_LINUX_ARM64=$(sha_for "latch-aarch64-unknown-linux-gnu.tar.gz")
SHA_LINUX_X64=$(sha_for "latch-x86_64-unknown-linux-gnu.tar.gz")

cat <<EOF
class Latch < Formula
  desc "Use credentials. Never hold them. Zero-secret proxy, MCP gateway, and Remote Hub"
  homepage "https://github.com/${REPO}"
  version "${VERSION}"
  license "AGPL-3.0-only"

  on_macos do
    if Hardware::CPU.arm?
      url "https://github.com/${REPO}/releases/download/v#{version}/latch-aarch64-apple-darwin.tar.gz"
      sha256 "${SHA_DARWIN_ARM64}"
    else
      url "https://github.com/${REPO}/releases/download/v#{version}/latch-x86_64-apple-darwin.tar.gz"
      sha256 "${SHA_DARWIN_X64}"
    end
  end

  on_linux do
    if Hardware::CPU.arm?
      url "https://github.com/${REPO}/releases/download/v#{version}/latch-aarch64-unknown-linux-gnu.tar.gz"
      sha256 "${SHA_LINUX_ARM64}"
    else
      url "https://github.com/${REPO}/releases/download/v#{version}/latch-x86_64-unknown-linux-gnu.tar.gz"
      sha256 "${SHA_LINUX_X64}"
    end
  end

  def install
    bin.install "latch"
  end

  test do
    assert_match version.to_s, shell_output("#{bin}/latch --version")
  end
end
EOF
