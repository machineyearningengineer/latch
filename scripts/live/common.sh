# shellcheck shell=bash
# Shared by the live-check scripts in this directory; sourced, not run.
# Needs python3.

# A path made absolute and normal (symlinks, `.` and `..` resolved), whether
# or not it exists yet.
real() { python3 -c 'import os, sys; print(os.path.realpath(sys.argv[1]))' "$1"; }

# Whether one of two paths is the other or lies under it. Names are compared
# ignoring case (macOS volumes usually do), and existing directories by
# identity, which also catches firmlinks and bind mounts.
overlaps() {
  python3 - "$1" "$2" <<'PY'
import os, sys
a, b = (os.path.realpath(p) for p in sys.argv[1:3])
def under(x, y):
    x, y = x.casefold(), y.casefold().rstrip("/") + "/"
    return (x + "/").startswith(y)
def chain(p):
    while True:
        yield p
        if os.path.dirname(p) == p:
            return
        p = os.path.dirname(p)
def same(x, y):
    try:
        return os.path.samefile(x, y)
    except OSError:
        return False
hit = under(a, b) or under(b, a)
hit = hit or any(same(x, b) for x in chain(a)) or any(same(x, a) for x in chain(b))
sys.exit(0 if hit else 1)
PY
}

# The issuer's site directory is uploaded whole, so it may hold only what
# `latch oidc publish` writes, as plain files and directories: no symlink
# that an upload tool could follow into a latch home. Checks that `$1` is
# absent or such a directory, and lies apart from each later argument.
check_site() {
  local site="$1" home
  shift
  for home in "$@"; do
    ! overlaps "$site" "$home" || die "$site overlaps $home; publish to a directory of its own"
  done
  python3 - "$site" <<'PY' || exit 1
import os, stat, sys
root = sys.argv[1].rstrip("/") or "/"
allowed = {
    ".nojekyll": "f",
    ".well-known": "d",
    ".well-known/openid-configuration": "f",
    ".well-known/jwks.json": "f",
}
if not os.path.lexists(root):
    sys.exit(0)
if not stat.S_ISDIR(os.lstat(root).st_mode):
    sys.exit(f"error: {root} is not a plain directory")
def fail(err):
    sys.exit(f"error: cannot read {err.filename}: {err.strerror}")
for parent, dirs, files in os.walk(root, onerror=fail):
    for name in dirs + files:
        path = os.path.join(parent, name)
        mode = os.lstat(path).st_mode
        kind = "d" if stat.S_ISDIR(mode) else "f" if stat.S_ISREG(mode) else "?"
        if allowed.get(os.path.relpath(path, root)) != kind:
            sys.exit(f"error: {path} is not something latch oidc publish writes; use an empty directory")
PY
}
