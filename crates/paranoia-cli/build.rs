//! Records the commit the binary was built from, so `--version` can print it (PSB-VERSIONING: the version string
//! identifies the exact source). `PARANOIA_COMMIT` overrides it (for builds from a source archive).

use std::process::Command;

fn main() {
    let commit = std::env::var("PARANOIA_COMMIT").ok().filter(|c| !c.is_empty()).or_else(|| {
        let out = Command::new("git").args(["rev-parse", "--short=12", "HEAD"]).output().ok()?;
        out.status.success().then(|| String::from_utf8_lossy(&out.stdout).trim().to_string())
    });
    println!("cargo:rustc-env=PARANOIA_COMMIT={}", commit.filter(|c| !c.is_empty()).unwrap_or_else(|| "unknown".into()));
    println!("cargo:rerun-if-env-changed=PARANOIA_COMMIT");
    println!("cargo:rerun-if-changed=../../.git/HEAD");
    println!("cargo:rerun-if-changed=../../.git/refs/heads");
}
