use std::path::Path;

/// Copies a binary in a process of its own. Were this one to write the file, a process that
/// another test starts meanwhile could hold it open for writing, and Linux would refuse to run it.
pub fn binary(from: impl AsRef<Path>, to: impl AsRef<Path>) {
    let copied = std::process::Command::new("cp")
        .arg(from.as_ref())
        .arg(to.as_ref())
        .status()
        .unwrap();
    assert!(copied.success());
}
