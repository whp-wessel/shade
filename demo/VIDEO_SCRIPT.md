# `shade` — 2:30 Hackathon Demo Video Script & Runbook

## Pre-Recording Checklist (30 seconds)
1. Ensure Virtax is healthy: `vx node list`
2. Launch the hardened stack + 6 microVMs from ONE shared Virtax template `Point`:
   ```bash
   bash demo/run-demo.sh
   source /tmp/shade-demo/demo.env
   ```
3. Open the Operator Web UI (`http://127.0.0.1:8480`) and authenticate with `$SHADE_API_KEY`.
4. Keep a clean terminal side-by-side:
   ```bash
   shade-ctl verify
   watch -n 3 shade-ctl machines
   ```

---

## Shot-by-Shot Script (2:30 Total)

### 0:00 – 0:25 | The AI Sandbox Provider's Trilemma
- **On Screen:** `shade` Fleet Risk Matrix + top green **Zero-Inspection Privacy Guarantee** bar (`0 B Guest RAM · 0 B Guest Disk · 0 B L7 Payload · 0 In-Guest Exec`) + `shade-ctl verify` passing 6/6 (`~33 µs/window` pure-Rust inference, Bearer auth active).
- **Narration:**
  > "Running thousands of AI coding agent sandboxes on microVMs hits a brutal trilemma: stop cryptominers, port scanners, and prompt-injected agents immediately—without reading customer RAM, mounting disks, breaking TLS, or falsely killing `llama.cpp` or `cargo build`.
  > That's why we built **shade** natively for Virtax."

### 0:25 – 1:10 | Physics-Only Detection, `llama.cpp` Immunity & Mid-Session Prompt Injection
- **On Screen:** 6 Virtax microVMs forked from one shared template `Point`:
  - `demo-benign-web`, `demo-benign-build` (`gcc -O2`), and **`demo-benign-ai` (real `llama.cpp` SmolLM2-135M)** all stay **GREEN** (`>99% benign`).
  - **`demo-ai-agent-pwned`** starts **GREEN** running `llama.cpp` for 25s matching its sibling baseline—then gets **prompt-injected** mid-session and begins exfiltrating a repo archive! Per-`Point` sibling drift spikes immediately alongside `demo-sim-miner` (`xmrig`) and `demo-sim-scanner` (`nmap`).
- **Action:** Click `demo-benign-ai` → trigger manual **`Fork`** to prove even forced Shadow-Fork clears `llama.cpp` (`host_miner_prob < 1%` → `FALSE_POSITIVE_CLEARED`)!
- **Narration:**
  > "Without any in-guest agent or payload inspection, `shade-agent` runs lock-free `PERCPU_HASH` eBPF hooks ahead of Virtax's `at_the_machine` plus KVM tracepoints and per-vCPU PMU counters. `llama.cpp` and `gcc` stay 99.5% GREEN—even if you manually Shadow-Fork `llama.cpp`, our trained Host Specialist clears it cleanly—while our prompt-injected AI agent immediately diverges from its `Point` siblings."

### 1:10 – 2:05 | Live Transparent Shadow-Fork Detonation Theater (5s Early-Exit!)
- **On Screen:** Switch to **Shadow-Fork Verification Theater**.
- **Narration:**
  > "On alerts or head disagreement, `shade` never guesses and never kills the user's workspace. It captures a live Virtax `Point` (~120–300ms), boots an ephemeral clone into `shade-quarantine` (~100–150ms) where Virtax enforces `Allow(sinkhole) + Deny(0.0.0.0/0)`, and transparently intercepts DNS and any-port TCP via shadow-only eBPF DNAT.
  > Watch `demo-ai-agent-pwned` detonate live: fake DNS answered with 0 QNAMEs logged, real 3-way TCP handshakes completed into our tarpit, 770 KB of exfil trapped with 0 bytes of payload logged—**early-exit confirmed in 5 seconds**, shadow clone destroyed, forensic `Point` retained, and surgical multi-NIC Virtax egress rules applied with a live `Before → After` diff."

### 2:05 – 2:30 | One-Click Reversible Egress & Upstream Virtax Merge Path
- **On Screen:** Click **"Restore Original Egress"** on a contained VM, export the privacy-clean incident JSON bundle, and flash `docs/UPSTREAM_INTEGRATION.md` + `crates/shade-core`.
- **Narration:**
  > "Operators can restore exact prior egress across all NICs in one click, deploy in 5 minutes with `deploy/install.sh`, or embed our zero-dependency `shade-core` crate directly inside `boxd-sh/virtax` using our 4-file upstream RFC."
