//! Build script: compiles the Aggregat 4 Linux-to-Win32 Syscall Bridge
//! (no CRT / no msvcrt) into a PE32+ template that `src/main.rs` embeds
//! and extends with the `.rattle` section at packaging time.

use std::env;
use std::path::PathBuf;
use std::process::Command;

fn main() {
    println!("cargo:rerun-if-changed=runtime/a4_linux_bridge.c");
    println!("cargo:rerun-if-changed=build.rs");

    let manifest_dir = PathBuf::from(
        env::var_os("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR no está definido"),
    );
    let out_dir = PathBuf::from(env::var_os("OUT_DIR").expect("OUT_DIR no está definido"));
    let source = manifest_dir.join("runtime").join("a4_linux_bridge.c");
    let template = out_dir.join("bridge_template.exe");

    let compiler = "x86_64-w64-mingw32-gcc";
    let status = Command::new(compiler)
        .args([
            "-O3",
            "-s",
            "-nostdlib",
            "-e",
            "mainCRTStartup",
            "-mconsole",
            "-ffreestanding",
            "-fno-builtin",
            "-fno-stack-protector",
            "-fno-tree-loop-distribute-patterns",
            "-Wl,--disable-reloc-section",
        ])
        .arg(&source)
        .arg("-o")
        .arg(&template)
        .arg("-lkernel32")
        .current_dir(&manifest_dir)
        .status()
        .unwrap_or_else(|err| {
            panic!(
                "no se pudo ejecutar `{compiler}` para compilar runtime/a4_linux_bridge.c: {err}"
            )
        });

    if !status.success() {
        panic!(
            "falló la compilación de runtime/a4_linux_bridge.c con {compiler} (estado {status})"
        );
    }
}
