use std::path::Path;

fn main() {
    let ebpf_obj = Path::new("../shade-ebpf/target/shade_ebpf.o");
    println!("cargo:rerun-if-changed=../shade-ebpf/target/shade_ebpf.o");
    println!("cargo:rustc-check-cfg=cfg(has_embedded_ebpf)");
    if ebpf_obj.exists() {
        println!("cargo:rustc-cfg=has_embedded_ebpf");
    }
}
