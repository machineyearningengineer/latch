"""An MCP server for route tests. `held_server.py ROOT`: it logs each start and each `tools/call` to
ROOT/log, holds any message whose method (`/` as `-`) or call name has a file ROOT/hold-NAME, and
holds a shared lock on ROOT/server.lock until it exits (at most a minute). Given `--lease-fd`, it
leaves a helper in a session of its own, which logs when that channel closes."""
import fcntl, json, os, select, signal, sys, time

root = sys.argv[1]


def log(line):
    with open(f"{root}/log", "a") as f:
        f.write(line + "\n")


def hold(name):
    name = name.replace("/", "-")
    if os.path.exists(f"{root}/hold-{name}"):
        log(f"held {name}")
        while os.path.exists(f"{root}/hold-{name}"):
            time.sleep(0.02)


def watch_channel(leaves):
    os.setsid()
    os.close(leaves)
    for fd in range(3):
        os.close(fd)
    if select.select([3], [], [], 60)[0] and not os.read(3, 1):
        log("channel closed")
    os._exit(0)


if "--lease-fd" in sys.argv:
    left, leaves = os.pipe()
    if os.fork() == 0:
        watch_channel(leaves)
    # Until it has left the group, a revoke would kill it too.
    os.close(leaves)
    os.read(left, 1)
# The helper must not inherit the lock. Multiple servers can share a test directory.
signal.alarm(60)
lifetime = open(f"{root}/server.lock", "a")
fcntl.flock(lifetime, fcntl.LOCK_SH)
log("start")
for line in sys.stdin:
    msg = json.loads(line)
    if msg.get("id") is None:
        continue
    method, params = msg["method"], msg.get("params") or {}
    if method == "tools/call":
        name = params["arguments"]["name"]
        log(f"call {name}")
        hold(name)
        res = {"content": [{"type": "text", "text": name}]}
    else:
        hold(method)
        res = {"tools": [{"name": "ping", "inputSchema": {"type": "object"}}]}
        if method == "initialize":
            res = {"protocolVersion": "2025-11-25", "capabilities": {}, "serverInfo": {"name": "s", "version": "1"}}
    sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": msg["id"], "result": res}) + "\n")
    sys.stdout.flush()
time.sleep(60)
