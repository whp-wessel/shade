# `shade` — 2:30 Hackathon Demo Video Script & Runbook

## Pre-Recording Checklist (30 seconds)
1. Ensure Virtax is healthy: `vx node list`
2. Launch the full stack + 5 microVMs from a shared Virtax template `Point`:
   ```bash
   bash demo/run-demo.sh
   ```
3. Open the Operator Web UI in Chrome (dark mode, 1440×900): `http://<host>:8480`
4. Keep a clean terminal side-by-side with:
   ```bash
   shade-ctl --url http://127.0.0.1:8480 status
   ```

---

## Shot-by-Shot Script (2:30 Total)

### 0:00 – 0:25 | The Cloud Provider's Trilemma
- **On Screen:** `shade` Fleet Risk Matrix + top green **Zero-Inspection Privacy Guarantee** bar (`0 B Guest RAM · 0 B Guest Disk · 0 B L7 Payload · 0 In-Guest Exec`).
- **Narration:**
  > "Every multi-tenant microVM platform hits a brutal trilemma: stop cryptominers, scanners, and hijacked AI sandboxes—without reading customer RAM, mounting tenant disks, breaking TLS, or accidentally killing someone's `cargo build`.
  > That's why we built **shade** natively for Virtax."

### 0:25 – 1:15 | Physics-Only Detection & Hard-Negative Immunity
- **On Screen:** 5 Virtax microVMs forked from one shared template `Point`:
  - `demo-benign-web` & `demo-benign-build` (compiling C/Rust at ~90% CPU) stay **GREEN**.
  - `demo-sim-miner` (real `xmrig` RandomX), `demo-sim-scanner` (real `nmap` SYN sweep), and `demo-sim-c2` (jittered C2 beacon) transition to **AMBER**.
- **Action:** Click `demo-sim-miner` and `demo-benign-build` to open the **Explainability Drawer** showing the Two-Head Fusion probabilities (Network Head trained on public PCAPs + Host-Physics Head trained on live Virtax KVM/PMU counters) and top-3 feature attributions (`kvm_hlt_ratio`, `pmu_llc_miss_ratio`, `net_syn_ack_ratio`).
- **Narration:**
  > "Without installing any in-guest agent or reading a single payload byte, `shade-agent` attaches passive TCX eBPF hooks ahead of Virtax's own tap filter plus KVM exit tracepoints and per-vCPU hardware PMU counters—at under 0.5% host CPU and 12 MB RAM.
  > Notice `demo-benign-build` stays **GREEN** despite heavy CPU because its disk I/O and CPU variance match benign compilation—while real `xmrig`, `nmap`, and our jittered C2 beacon immediately light up **AMBER**."

### 1:15 – 2:05 | Live Shadow-Fork Verification Theater (The Signature Virtax Feature)
- **On Screen:** Switch to the **Shadow-Fork Verification Theater** tab.
- **Narration:**
  > "On medium-confidence alerts, we never guess and we never disrupt the customer. Because Virtax snapshots live memory into a `Point` in ~95 milliseconds and boots a clone in ~85 milliseconds, `shade` silently forks the suspect VM into an isolated `shade-quarantine` network with zero internet access while the production VM keeps running untouched.
  > Watch the live timeline: Point captured in under 100ms, shadow clone booted in under 100ms, and inside quarantine the sinkhole catches the scanner's SYN spray and the miner's Stratum reconnects. Within 20 seconds, `shade` confirms abuse with 100% certainty, destroys the ephemeral shadow clone, preserves the forensic `Point` ID, and surgically locks down the original VM's Virtax egress rules."

### 2:05 – 2:30 | One-Click Reversible Egress & 5-Minute Operator Deployment
- **On Screen:** Click **"Restore Original Egress"** on a contained VM, export the privacy-clean incident JSON bundle from the Audit tab, and run `shade-ctl status` & `shade-ctl machines` in the terminal.
- **Narration:**
  > "Because containment never destroys tenant VMs and snapshots prior Virtax egress rules in SQLite, operators can restore egress in one click, inspect the retained forensic `Point`, or control everything via `shade-ctl`—and deploy `shade` on any Virtax cluster in under 5 minutes with `deploy/install.sh`."
