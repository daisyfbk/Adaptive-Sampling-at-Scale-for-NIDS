use std::env;
use std::ffi::OsStr;

const EBPF_FILE_PATH: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/bpf/strategies");

fn main() {
    for entry in std::fs::read_dir(EBPF_FILE_PATH).unwrap() {
        let entry = entry.unwrap();
        let path = entry.path();
        if path.extension() == Some(OsStr::new("c")) {
            if ! std::process::Command::new("clang")
                .arg("-O3").arg("-g")
                .arg("-target").arg("bpf")
                .arg("-c").arg(&path)
                .arg("-o").arg(path.with_extension("o"))
                .status().unwrap()
                .success() {
                    panic!("Failed compiling BPF program")
                }
        }
    }
}