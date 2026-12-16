// Exercise both distribution paths using local synthetic releases only.
const assert = require("node:assert/strict");
const fs = require("node:fs");
const crypto = require("node:crypto");
const path = require("node:path");
const os = require("node:os");
const { execFileSync, spawnSync } = require("node:child_process");
const dir = fs.mkdtempSync(path.join(os.tmpdir(), "latch-test-"));
const bin = path.join(dir, "bin", "latch");
const file = (name) => path.join(dir, name);
const write = (name, content) => fs.writeFileSync(file(name), content, { mode: 0o755 });
const pkg = require("../npm/latch/package.json");
const arch = process.arch === "arm64" ? "aarch64" : "x86_64";
const osName = process.platform === "darwin" ? "apple-darwin" : "unknown-linux-gnu";
const archive = `latch-${arch}-${osName}.tar.gz`;
function release(version, schema = 3, ipc = 1) {
  write("latch", `#!/bin/sh
if [ "$2" = "--json" ]; then
  echo '${JSON.stringify({version, schema, ipc})}'
else
  echo "latch ${version}"
fi
`);
  execFileSync("tar", ["-czf", file(archive), "-C", dir, "latch"]);
  const sha = crypto.createHash("sha256").update(fs.readFileSync(file(archive))).digest("hex");
  write("SHA256SUMS.txt", `${sha}  ${archive}\n`);
}
function run(args, ok, latest = "1.0.0", pin = "") {
  const out = spawnSync("sh", [path.join(__dirname, "install.sh"), ...args], {
    encoding: "utf8", env: {
      PATH: dir + ":/usr/bin:/bin", HOME: dir, LATCH_INSTALL_DIR: file("bin"),
      LATCH_VERSION: pin, LATEST: latest,
    },
  });
  assert.equal(out.status === 0, ok, out.stderr + out.stdout);
}
async function test() {
  write("curl", `#!/bin/sh
for arg do
  case "$arg" in
    */latest) echo "https://github.com/machineyearningengineer/latch/releases/tag/v$LATEST"; exit ;;
    https://*) src="$HOME/\${arg##*/}" ;;
  esac
  dest=$arg
done
cp "$src" "$dest"
`);
  run(["--check"], true);
  assert(!fs.existsSync(bin));
  release("1.0.0");
  run([], true);
  const old = fs.statSync(bin).ino;
  run(["--update"], true);
  run([], false, "0.9.0");
  release("1.1.0", "3");
  run(["--update"], false, "1.1.0");
  release("1.1.0", 2);
  run(["--update"], false, "1.1.0");
  release("1.1.0", 3, 2);
  run(["--update"], false, "1.1.0");
  release("1.0.0");
  run(["--update"], false, "1.1.0");
  write("SHA256SUMS.txt", "bad");
  run(["--update"], false, "1.1.0");
  assert.equal(fs.statSync(bin).ino, old);
  release("1.1.0");
  // Simulate an interruption between updating the receipt and replacing the binary.
  const receipt = file("bin/.latch-release");
  const prior = fs.readFileSync(receipt, "utf8").trim().split(" ")[1];
  fs.writeFileSync(receipt, `latest pending ${prior}\n`);
  run(["--update"], true, "1.1.0");
  assert.notEqual(fs.statSync(bin).ino, old);
  assert.equal(execFileSync(bin, ["--version"], {encoding:"utf8"}).trim(), "latch 1.1.0");
  run([], true, "", "v1.1.0");
  const pinned = fs.statSync(bin).ino;
  release("1.2.0");
  run(["--update"], true, "1.2.0");
  assert.equal(fs.statSync(bin).ino, pinned);

  run([], true, "1.2.0");
  fs.appendFileSync(bin, "# replaced externally");
  run(["--update"], false, "1.3.0");

  fs.writeFileSync(bin, "#!/bin/sh\nexit 1\n");
  run([], false, "1.2.0");
  run(["--repair"], true, "1.2.0");

  fs.copyFileSync(path.join(__dirname, "../npm/latch/install.js"), file("install.js"));
  write("package.json", JSON.stringify(pkg));
  global.fetch = async url => new Response(fs.readFileSync(file(path.basename(url))));
  delete process.env.LATCH_SKIP_DOWNLOAD;
  const npm = require(file("install.js"));
  release(pkg.version);
  await npm.install();
  const installed = fs.statSync(npm.BIN_PATH).ino;
  release("99.0.0");
  await assert.rejects(npm.install(), /version/);
  write("SHA256SUMS.txt", "bad");
  await assert.rejects(npm.install(), /Checksum/);
  assert.equal(fs.statSync(npm.BIN_PATH).ino, installed);
  console.log("Native and npm installer checks passed");
}
test().finally(() => fs.rmSync(dir, {recursive: true, force: true}));
