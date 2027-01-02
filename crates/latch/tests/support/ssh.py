#!/usr/bin/python3
import json, os, subprocess, sys, time
root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
args = sys.argv[1:]
with open(root + "/ssh.log", "a") as log:
    log.write(json.dumps({"args": args, "env": dict(os.environ)}) + "\n")
dest, command = args[args.index("--") + 1:]
machine = root + "/" + dest.split("@")[1]
if os.path.exists(machine + "/down"):
    sys.stderr.write("ssh: connect to host port 22: Connection refused\n")
    sys.exit(255)
env = {"HOME": machine, "PATH": machine + "/bin:" + root + "/bin:/usr/bin:/bin", "LATCH_HOME": machine + "/s",
       "LATCH_MASTER_KEY_FILE": machine + "/k", "LATCH_HTTP_PORT": "0", "LATCH_NO_OPEN": "1"}
if os.path.exists(machine + "/restricted"):
    command = "latch home serve"
print("Welcome. {not json}", flush=True)
# As under sshd, no process of the calling machine is above the command.
alive, living = os.pipe()
if os.fork():
    os.close(living)
    os.read(alive, 1)
    os._exit(255)
if os.fork():
    os._exit(0)
if command.rstrip("'").endswith("home serve"):
    served = os.fork()
    if not served:
        os.close(living)
        os.execve("/bin/sh", ["sh", "-c", "exec " + command], env)
    with open(machine + "/serving", "a") as pids:
        pids.write("%d\n" % served)
    os.close(0)
    os.close(1)
    os.waitpid(served, 0)
    os._exit(0)
end = subprocess.Popen(["/bin/sh", "-c", "exec " + command], stdin=subprocess.PIPE,
                       stdout=subprocess.PIPE, env=env)
def leave():
    end.stdin.close()
    end.wait()
    sys.exit(255)
sys.stdout.buffer.write(end.stdout.readline())
sys.stdout.flush()
for line in sys.stdin.buffer:
    step, hit = json.loads(line)["ask"], None
    cut = json.load(open(root + "/cut")) if os.path.exists(root + "/cut") else None
    if cut and cut["step"] == step:
        if cut["after"] == 0:
            os.remove(root + "/cut")
            hit = cut["lose"]
        else:
            cut["after"] -= 1
            json.dump(cut, open(root + "/cut", "w"))
    if hit == "request":
        leave()
    hold = root + "/hold"
    if os.path.exists(hold):
        wanted = json.load(open(hold))
        if wanted["by"] == os.path.basename(os.environ["HOME"]) and wanted["step"] == step:
            if wanted["after"] == 0:
                open(root + "/holding", "w").close()
                while os.path.exists(hold):
                    time.sleep(0.02)
            else:
                wanted["after"] -= 1
                json.dump(wanted, open(hold, "w"))
    end.stdin.write(line)
    end.stdin.flush()
    reply = end.stdout.readline()
    if hit == "reply" or not reply:
        leave()
    sys.stdout.buffer.write(reply)
    sys.stdout.flush()
leave()
