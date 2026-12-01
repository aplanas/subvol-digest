use std::env;
use std::path::PathBuf;

use libbpf_cargo::SkeletonBuilder;

const SOURCE: &str = "src/bpf/guard.bpf.c";

fn main() {
    let out = PathBuf::from(env::var_os("OUT_DIR").unwrap()).join("guard.skel.rs");
    let clang = env::var_os("CLANG").unwrap_or_else(|| "clang".into());

    SkeletonBuilder::new()
        .source(SOURCE)
        .clang(clang)
        .build_and_generate(&out)
        .expect("cannot build the BPF program");

    println!("cargo:rerun-if-changed={SOURCE}");
    println!("cargo:rerun-if-env-changed=CLANG");
}
