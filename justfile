set shell := ["bash", "-euo", "pipefail", "-c"]

# Build all Rust binaries
build:
    cargo build --workspace --release

# Compile C CO-RE eBPF object (Linux x86_64 or aarch64 with clang + BTF)
build-ebpf:
    mkdir -p crates/shade-ebpf/target
    bpftool btf dump file /sys/kernel/btf/vmlinux format c > crates/shade-ebpf/target/vmlinux.h
    arch_flag="-D__TARGET_ARCH_x86"; \
    if [ "$(uname -m)" = "aarch64" ] || [ "$(uname -m)" = "arm64" ]; then arch_flag="-D__TARGET_ARCH_arm64"; fi; \
    clang -O2 -g -target bpf ${arch_flag} -I crates/shade-ebpf/target \
        -c crates/shade-ebpf/src/shade_ebpf.c -o crates/shade-ebpf/target/shade_ebpf.o

# Build React + Tailwind operator UI
build-ui:
    cd ui && npm ci && npm run build

# Format, clippy, unit tests, and static privacy audit
check:
    cargo fmt --check
    cargo clippy --workspace --all-targets -- -D warnings
    cargo test --workspace
    just privacy-audit

# Static privacy & secret hygiene audit
privacy-audit:
    ! grep -rnE "MachineHandle::exec|MachineHandle::fs|/proc/.*/mem|process_vm_readv" crates/shade-agent crates/shade-ebpf
    ! grep -rnE "VIRTAX_API_KEY=|vx_live_|vx_secret_|BEGIN PRIVATE KEY" . --exclude-dir=.git --exclude-dir=target --exclude-dir=node_modules

# Run live Virtax integration tests (requires VIRTAX_API and VIRTAX_API_KEY)
test-live:
    cargo test --package shade-controller --test virtax_live_integration -- --ignored --nocapture

# Train Two-Head Fusion models from public PCAPs + Virtax live captures
train:
    python3 ml/train.py

# Run reproducible live hackathon demo
demo:
    bash demo/run-demo.sh
