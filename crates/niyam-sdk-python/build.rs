//! On macOS a Python extension module (`cdylib`) must be linked with
//! `-undefined dynamic_lookup` so the CPython symbols it references are resolved by
//! the host interpreter at import time rather than at link time. maturin passes
//! this automatically; emitting it here lets a plain `cargo build`/`cargo test` of
//! the workspace link the extension too. A no-op on other platforms (Linux allows
//! undefined symbols in shared objects; Windows links the Python import library).

fn main() {
    #[cfg(target_os = "macos")]
    {
        println!("cargo:rustc-cdylib-link-arg=-undefined");
        println!("cargo:rustc-cdylib-link-arg=dynamic_lookup");
    }
}
