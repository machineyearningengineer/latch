"""Stands in for Browser Relay's adapter behind latch. It asks twice on its lease channel, then
sends a request latch cannot negotiate. Each tool call answers with what fd 3 was, its
arguments, what it heard, and whether the environment names the channel."""
import json, os, socket, stat, sys
def fd3():
    try: return "socket" if stat.S_ISSOCK(os.fstat(3).st_mode) else "other"
    except OSError: return "closed"
heard = [fd3()] + sys.argv[1:]
with open(__file__ + ".starts", "a") as starts: starts.write(heard[0] + "\n")
if "--lease-fd" in sys.argv:
    chan = socket.socket(fileno=int(sys.argv[sys.argv.index("--lease-fd") + 1])).makefile("rw")
    ask = {"type": "lease_request", "generation": "seam/v1", "tool": {"name": "browser-relay", "version": "1"},
        "capabilities": ["seam.lease"], "session_key": "c9PTXRESByL3b-gtfdlPQ3ymQY65N8ivte1EF4MnndI", "scopes": ["act"]}
    for rid, gen in [("a", "seam/v1"), ("b", "seam/v1"), ("c", "seam/v2")]:
        chan.write(json.dumps(dict(ask, request_id=rid, generation=gen)) + "\n")
        chan.flush()
        heard.append(json.loads(chan.readline()))
    heard.append(chan.readline())
heard.append("--lease-fd" in " ".join("%s=%s" % e for e in os.environ.items()))
for line in sys.stdin:
    msg = json.loads(line)
    if msg.get("id") is None: continue
    if msg["method"] == "initialize":
        res = {"protocolVersion": "2025-11-25", "capabilities": {}, "serverInfo": {"name": "a", "version": "1"}}
    elif msg["method"] == "tools/list":
        res = {"tools": [{"name": "heard", "inputSchema": {"type": "object"}}]}
    else:
        res = {"content": [{"type": "text", "text": json.dumps(heard)}]}
    print(json.dumps({"jsonrpc": "2.0", "id": msg["id"], "result": res}), flush=True)
