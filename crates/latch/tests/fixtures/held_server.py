"""An MCP server for route tests. `held_server.py ROOT`: it logs each start and each `tools/call` to
ROOT/log, holds any message whose method (`/` as `-`) or call name has a file ROOT/hold-NAME, and
rewrites ROOT/beat while it runs, for up to a minute after its stdin closes. Given `--lease-fd`, it
leaves a helper in a session of its own, which logs when that channel closes."""
import json, os, select, sys, threading, time

root = sys.argv[1]


def log(line):
    with open(f"{root}/log", "a") as f:
        f.write(line + "\n")


def beat():
    end = time.time() + 60
    while time.time() < end:
        with open(f"{root}/beat", "w") as f:
            f.write(str(time.time()))
        time.sleep(0.02)
    os._exit(0)


def hold(name):
    name = name.replace("/", "-")
    if os.path.exists(f"{root}/hold-{name}"):
        log(f"held {name}")
        while os.path.exists(f"{root}/hold-{name}"):
            time.sleep(0.02)


def watch_channel():
    os.setsid()
    for fd in range(3):
        os.close(fd)
    if select.select([3], [], [], 60)[0] and not os.read(3, 1):
        log("channel closed")
    os._exit(0)


log("start")
if "--lease-fd" in sys.argv and os.fork() == 0:
    watch_channel()
threading.Thread(target=beat, daemon=True).start()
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
