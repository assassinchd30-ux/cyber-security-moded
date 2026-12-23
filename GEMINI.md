# GEMINI.md — Project Rules (v10.2)

These rules govern all engineering, data preparation, telemetry processing, static
analysis, training, and evaluation work in `cyber-security-moded`.

## 1. Defensive-Only Posture & Environment Status
- **Defensive-only:** All code, prompts, rules, and fixtures must serve strictly
  defensive cybersecurity workflows (detection, triage, telemetry normalization,
  entity correlation, static slicing, and remediation). Never generate exploit
  payloads or offensive tooling.
- **Synthetic / sanitized fixtures only:** Unit tests and examples must use
  synthetic fixtures (RFC 5737 documentation IPs, `.invalid` domains) or
  approved sanitized open datasets.
- **PROTOTYPE / LAB:** This repository is a **PROTOTYPE / LAB** research
  codebase. It is not production-hardened or cleared for live SOC deployment
  without independent security review and hardening.

## 2. Cloud Boundaries & Egress Controls
- **Cloud training is NOT air-gapped:** Remote GPU training (including Google
  Colab and hosted cloud notebooks) is **not** air-gapped. Never assume or claim
  air-gap isolation for cloud runtimes.
- **Egress Block:** Customer alerts, tenant telemetry, PII, credentials,
  secrets, and proprietary logs must **never** be uploaded, pasted, logged, or
  sent to Google Colab or any external cloud service.

## 3. Compute Tiers & Precision Policy
- **A100 has NO native FP8:** Never configure FP8 training or inference on A100
  GPUs. Use **`bf16`** or **4-bit quantization (QLoRA/NF4)** on A100.
- **Model / hardware tier mapping:**
  - **L1** tier → **L4** GPU.
  - **L2 / L3** tiers → **A100-40GB** GPU (`bf16` or 4-bit).
  - **L4** tier (**MoE ~57B total parameters**) → **multi-GPU required**. Do
    not schedule L4 MoE runs on a single L4 or single A100-40GB.

## 4. Data Splitting & Evaluation Integrity
- **Deterministic SHA-256 grouped splits:** Build **80/10/10**
  (`train` / `val` / `locked_test`) splits using deterministic SHA-256 hashing
  over the group identifier.
- **Zero-overlap assertion:** Every split build must enforce a hard
  zero-overlap assertion ensuring no group appears in more than one split.
- **Locked test discipline:** Never tune hyperparameters, prompts, or thresholds
  on `locked_test`.

## 5. Telemetry & Correlation Pipeline
- **OCSF normalization:** Normalize heterogeneous security logs (Sysmon, Zeek,
  Suricata JSON) into minimal **OCSF** events with canonical entities and UTC
  timestamps.
- **DuckDB entity subgraphs:** Build time-windowed entity correlation subgraphs
  using **DuckDB** SQL before passing context downstream.

## 6. Deterministic Static Analysis Outside the LLM
- Run **Semgrep**, **CodeQL**, and **Joern** deterministically **outside the
  LLM**. Pass structured source-to-sink slices (with bounded code context) to
  models rather than relying on ungrounded LLM code scanning.

## 7. Sandboxed RL / GRPO Verification
- Execute **GRPO reward verification** strictly inside **gVisor**-isolated
  sandboxes. Do not run untrusted code verification directly on the host.

## 8. Offline Mode & Human-in-the-Loop Governance
- **Advisor API OFF in offline mode:** When operating in offline mode, the
  Advisor API must remain disabled (no external API calls).
- **Analyst Queue routing:** All **rejected proposals** must route to the
  **Analyst Queue** for human review. Never silently drop or auto-execute
  rejected proposals.
