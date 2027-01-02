//! A real `sshd` of the test's own, on loopback, and the real `ssh` in place of the stand-in. Its
//! keys and settings are all in the test's directory.
use std::process::Command;
use std::time::{Duration, Instant};

use super::support::Net;

pub struct Sshd {
    child: std::process::Child,
    port: u16,
}

impl Sshd {
    pub fn start(net: &Net) -> Self {
        let dir = net.root.join("ssh");
        std::fs::create_dir(&dir).unwrap();
        for key in ["host", "agent"] {
            let made = Command::new("/usr/bin/ssh-keygen")
                .args(["-q", "-t", "ed25519", "-N", "", "-f"])
                .arg(dir.join(key))
                .status();
            assert!(made.unwrap().success());
        }
        let at = |name: &str| dir.join(name).display().to_string();
        let free = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = free.local_addr().unwrap().port();
        drop(free);
        let config = format!(
            "ListenAddress 127.0.0.1:{port}\nHostKey {}\nAuthorizedKeysFile {}\nPidFile none\nStrictModes no\nUsePAM no\nPasswordAuthentication no\nKbdInteractiveAuthentication no\n",
            at("host"),
            at("allowed")
        );
        std::fs::write(at("sshd_config"), config).unwrap();
        let child = Command::new("/usr/sbin/sshd")
            .args(["-D", "-f", &at("sshd_config"), "-E"])
            .arg(net.root.join("sshd.log"))
            .spawn()
            .unwrap();
        let sshd = Self { child, port };
        sshd.allow(net, "", "/bin/sh -c \"$SSH_ORIGINAL_COMMAND\"");
        sshd.install(net);
        let end = Instant::now() + Duration::from_secs(10);
        while std::net::TcpStream::connect(("127.0.0.1", port)).is_err() {
            assert!(Instant::now() < end, "sshd did not start");
            std::thread::sleep(Duration::from_millis(50));
        }
        sshd
    }

    /// What the key may run from now on, with the environment of this stand-in machine.
    pub fn allow(&self, net: &Net, options: &str, command: &str) {
        let dir = net.root.join("ssh");
        let (root, new) = (net.root.display(), net.root.join("new"));
        let script = format!(
            "#!/bin/sh\nexec env -i HOME={0} PATH={root}/bin:/usr/bin:/bin LATCH_HOME={0}/s LATCH_MASTER_KEY_FILE={0}/k LATCH_HTTP_PORT=0 LATCH_NO_OPEN=1 {command}\n",
            new.display()
        );
        let run = dir.join("run");
        std::fs::write(&run, script).unwrap();
        let public = std::fs::read_to_string(dir.join("agent.pub")).unwrap();
        let line = format!("{options}command=\"/bin/sh {}\" {public}", run.display());
        std::fs::write(dir.join("allowed"), line).unwrap();
    }

    /// Makes `ssh` the real one from now on. It knows `new` from a config of its own.
    fn install(&self, net: &Net) {
        let dir = net.root.join("ssh");
        let at = |name: &str| dir.join(name).display().to_string();
        let host = std::fs::read_to_string(at("host.pub")).unwrap();
        let port = self.port;
        std::fs::write(at("known"), format!("[127.0.0.1]:{port} {host}")).unwrap();
        let user = Command::new("/usr/bin/id").arg("-un").output().unwrap();
        let user = String::from_utf8(user.stdout).unwrap();
        let config = format!(
            "Host new\n  HostName 127.0.0.1\n  Port {port}\n  IdentityFile {}\n  IdentitiesOnly yes\n  IdentityAgent none\n  UserKnownHostsFile {}\n",
            at("agent"),
            at("known")
        );
        std::fs::write(at("config"), config).unwrap();
        // `me` is a name for the tests: the account is the one they run as.
        let script = format!(
            "#!/bin/sh\nexec /usr/bin/ssh -F {} -l {} \"$@\"\n",
            at("config"),
            user.trim()
        );
        let ssh = net.root.join("bin/ssh");
        std::fs::write(&ssh, script).unwrap();
    }
}

impl Drop for Sshd {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}
