use std::{env, fs, path::PathBuf};

use anyhow::{Context as _, anyhow};
use aya_build::{Package, Toolchain};

/// Compiles sockowl-ebpf to BPF bytecode in OUT_DIR.
/// With AYA_BUILD_SKIP=1 an empty object is written so the userspace code
/// still compiles and its tests run without bpf-linker.
fn main() -> anyhow::Result<()> {
    if matches!(env::var("AYA_BUILD_SKIP").as_deref(), Ok("1" | "true")) {
        let out = PathBuf::from(env::var("OUT_DIR")?).join("sockowl");
        if !out.exists() {
            fs::write(&out, []).context("write placeholder eBPF object")?;
        }
    }
    let root_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR")?)
        .join("../sockowl-ebpf")
        .canonicalize()
        .context("find sockowl-ebpf")?;
    let root_dir = root_dir.to_str().ok_or_else(|| anyhow!("non-UTF-8 path"))?;
    println!("cargo:rerun-if-changed={root_dir}/src");
    println!("cargo:rerun-if-changed={root_dir}/../sockowl-common/src");
    // A fixed nightly (CI, release) or the latest one.
    println!("cargo:rerun-if-env-changed=SOCKOWL_EBPF_TOOLCHAIN");
    let toolchain = env::var("SOCKOWL_EBPF_TOOLCHAIN").ok().filter(|t| !t.is_empty());
    let toolchain = match &toolchain {
        Some(t) => Toolchain::Custom(t),
        None => Toolchain::default(),
    };
    aya_build::build_ebpf([Package { name: "sockowl-ebpf", root_dir, ..Default::default() }], toolchain)
}
