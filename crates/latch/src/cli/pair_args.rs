//! The flags of `latch hub pair`. A flag it does not know is an error: ignoring a misspelt
//! `--role` would pair with the role in `hub.toml` instead of the one that was asked for.

use super::grant_args::{unknown, value};

const VALUES: [&str; 4] = ["--subject", "--role", "--code", "--state-dir"];

pub fn check(args: &[String]) -> Result<(), String> {
    let mut rest = args.iter();
    while let Some(flag) = rest.next() {
        if VALUES.contains(&flag.as_str()) {
            value(rest.next(), flag, "<value>")?;
        } else if flag != "--json" {
            return Err(unknown(flag, &VALUES, "--json"));
        }
    }
    if !args.iter().any(|a| a == "--subject") {
        return Err("--subject <name> is required".to_owned());
    }
    Ok(())
}
