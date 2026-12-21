#!/bin/sh
# npm can resolve a bare directory/filename as a GitHub repository.
set -eu
cd "$(dirname "$0")/../.."
version=$(node -p "require('./npm/kernel/package.json').version")
archive="./artifacts/machineyearningengineer-latch-kernel-$version.tgz"
test -f "$archive"
npm publish "$archive" --access public --tag preview "$@"
