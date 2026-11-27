//! Compiles the eBPF steering program (Linux targets only).

use std::env;
use std::path::{Path, PathBuf};
use std::process::Command;

const SRC: &str = "bpf/steer.bpf.c";

fn main() {
    println!("cargo:rerun-if-changed={SRC}");
    println!("cargo:rerun-if-env-changed=CLANG");
    if env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("linux") {
        return;
    }
    let out = PathBuf::from(env::var("OUT_DIR").unwrap()).join("steer.bpf.o");
    let clang = env::var("CLANG").unwrap_or_else(|_| "clang".into());
    let mut cmd = Command::new(&clang);
    cmd.args(["-O2", "-g", "-Wall", "-Werror", "-target", "bpf", "-c", SRC, "-o"]).arg(&out);
    // Debian/Ubuntu keep <asm/types.h> in a multiarch directory that
    // `-target bpf` does not search.
    let arch = env::var("CARGO_CFG_TARGET_ARCH").unwrap();
    let multiarch = format!("/usr/include/{arch}-linux-gnu");
    if Path::new(&multiarch).is_dir() {
        cmd.arg(format!("-I{multiarch}"));
    }
    let status = cmd.status().unwrap_or_else(|e| {
        panic!("running {clang} for {SRC}: {e}\nInstall clang and libbpf headers (or set CLANG=/path/to/clang).")
    });
    assert!(status.success(), "{clang} failed to compile {SRC} (needs linux uapi and libbpf headers)");
}
