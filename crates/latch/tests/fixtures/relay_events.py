"""A stdio MCP server shaped like Browser Relay's adapter, for its events: it answers requests in
turn (a workflow beside the rest), sends events while a call runs, and keeps its history, with
its cursors, outside the process. A word appended to <dir>/history is an event."""
import json, os, sys, threading, time
root = sys.argv[1]
lock = threading.Lock()
streams = {}
def out(msg):
    with lock:
        sys.stdout.write(json.dumps(dict(msg, jsonrpc="2.0")) + "\n")
        sys.stdout.flush()
def log(line):
    with open(root + "/log", "a") as f: f.write(line + "\n")
def history():
    try: return open(root + "/history").read().split()
    except FileNotFoundError: return []
def item(n, word):
    return {"eventId": str(n), "name": "browser.control", "timestamp": "2026-01-01T00:00:00Z",
        "data": {"word": word, "pid": os.getpid()}}
def note(kind, sid, **params):
    params["_meta"] = {"io.modelcontextprotocol/subscriptionId": sid}
    out({"method": "notifications/events/" + kind, "params": params})
def watch():
    while True:
        words = history()
        for sid, at in list(streams.items()):
            for n in range(at, len(words)):
                note("event", sid, cursor=str(n + 1), **item(n + 1, words[n]))
                note("surprise", sid)
            if sid in streams: streams[sid] = len(words)
        time.sleep(0.02)
threading.Thread(target=watch, daemon=True).start()
def start(p):
    size, cursor = len(history()), p.get("cursor")
    if cursor is None: return size, False
    if cursor.isdigit() and int(cursor) <= size: return int(cursor), False
    return size, True
for line in sys.stdin:
    msg = json.loads(line)
    mid, method, p = msg.get("id"), msg.get("method"), msg.get("params") or {}
    if mid is None:
        if method == "notifications/cancelled":
            streams.pop(p["requestId"], None)
            log("cancelled %s" % p["requestId"])
        continue
    if method == "initialize":
        res = {"protocolVersion": "2025-11-25", "capabilities": {}, "serverInfo": {"name": "r", "version": "1"}}
    elif method == "server/discover":
        res = {"capabilities": {"extensions": {"io.modelcontextprotocol/events": {}}}}
    elif method == "tools/list":
        res = {"tools": [{"name": "act", "inputSchema": {"type": "object"}}]}
    elif method == "events/list":
        res = {"events": [{"name": "browser.control", "delivery": ["push", "poll"]},
            {"name": "private.notes", "delivery": ["push"]}]}
    elif method == "events/poll":
        at, truncated = start(p)
        words = history()
        res = {"events": [item(n + 1, words[n]) for n in range(at, len(words))],
            "cursor": str(len(words)), "truncated": truncated, "hasMore": False, "nextPollMs": 1000}
    elif method == "events/stream":
        if p["name"] != "browser.control":
            out({"id": mid, "error": {"code": -32023, "message": "Unknown event", "data": {"kind": "event"}}})
            continue
        at, truncated = start(p)
        log("stream %s" % json.dumps(p, sort_keys=True))
        note("active", mid, cursor=str(at), truncated=truncated, heartbeatMs=30000)
        streams[mid] = at
        continue
    else:
        args = p.get("arguments") or {}
        if args.get("quit"): os._exit(1)
        if args.get("quit_later"): threading.Timer(0.2, os._exit, [1]).start()
        if args.get("workflow"):
            # As a workflow runs: other requests are answered meanwhile.
            done = {"id": mid, "result": {"content": [{"type": "text", "text": "done"}]}}
            threading.Timer(args["workflow"], out, [done]).start()
            continue
        time.sleep(args.get("sleep", 0))
        res = {"content": [{"type": "text", "text": str(os.getpid())}]}
    out({"id": mid, "result": res})
