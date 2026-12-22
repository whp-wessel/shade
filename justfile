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
    clang -O2 -g -target bpf ${arch_flag} -isystem crates/shade-ebpf/target \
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
    ! grep -rnE "MachineHandle::exec|MachineHandle::fs|/proc/.*/mem|process_vm_readv" crates/shade-agent crates/shade-ebpf crates/shade-core
    ! git grep -nE "VIRTAX_API_KEY=[\"']?[A-Za-z0-9_-]{8,}|vx_(live|secret)_[A-Za-z0-9]{8,}|BEGIN [A-Z ]*PRIVATE KEY"

# Run live Virtax integration tests (requires VIRTAX_API and VIRTAX_API_KEY)
test-live:
    cargo test --package shade-controller --test virtax_live_integration -- --ignored --nocapture

# Train Two-Head Fusion models from public PCAPs + Virtax live captures
train:
    python3 ml/train.py

# Provision `shade-workloads-base` disk on a Virtax cluster
demo-provision:
    bash demo/provision-base-disk.sh

# Run reproducible live demo
demo:
    bash demo/run-demo.sh
