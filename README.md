# cyber-security-moded

**Status:** `PROTOTYPE / LAB` · **Posture:** Strictly defensive cybersecurity only · **Fixtures:** Synthetic only

Milestone 1 establishes deterministic, local, stdlib/DuckDB foundations for defensive telemetry normalization, time-windowed entity correlation, source-to-sink static slicing, and leak-free grouped dataset splitting. See [GEMINI.md](GEMINI.md) for full v10.2 project rules.

## Key v10.2 Guardrails

- **Defensive-only & PROTOTYPE/LAB:** Synthetic or approved sanitized open fixtures only; not cleared for live production SOC use without independent review.
- **Cloud training is NOT air-gapped + Egress Block:** Never send customer alerts, tenant telemetry, PII, or secrets to Google Colab or external cloud runtimes.
- **Hardware & precision:** A100 has no FP8 (use `bf16` or 4-bit). Tier targets: **L1 = L4**, **L2/L3 = A100-40GB**, **L4 MoE (~57B total) = multi-GPU required**.
- **Data integrity:** Deterministic SHA-256 grouped 80/10/10 (`train` / `val` / `locked_test`) splits with mandatory zero-overlap assertions.
- **Pipeline separation:** Minimal **OCSF** + **DuckDB** time-window subgraphs; **Semgrep / CodeQL / Joern** run outside the LLM; **gVisor** sandboxes for GRPO rewards.
- **Governance:** **Advisor API OFF** in offline mode; rejected proposals route to the **Analyst Queue**.

## Repository Layout

```text
.
├── .github/workflows/ci.yml   # ruff, py_compile, pytest -v on main
├── GEMINI.md                  # v10.2 project rules
├── data/
│   ├── fetch_open_data.py     # Allowlisted public CISA KEV + SigmaHQ fetcher
│   └── build_splits.py        # Deterministic SHA-256 grouped 80/10/10 splitter
├── telemetry/
│   ├── ocsf_normalizer.py     # Sysmon, Zeek, Suricata JSON -> minimal OCSF
│   └── correlate_graph.py     # DuckDB time-window entity subgraph JSON
├── analysis/static_slice.py   # semgrep --json -> source-to-sink slices
├── gateway/rev_c_controls.py  # v10.2 (Rev C) fail-closed control-plane gates
├── agents/.gitkeep            # Placeholder (future milestone)
├── colab/train_l1_guardrail.py # Layer 1 ModernBERT-large L4 (bf16, no FP8) trainer
└── tests/                     # Synthetic unit test suite
```

## Verified Lab Results

Evaluated strictly on held-out, zero-overlap `locked_test` (`n=60`: 47 `high_priority_alert`, 13 `routine_benign`; `zero_overlap_verified: true`) from the 600-row public CISA KEV + SigmaHQ slice (`train=480`, `val=60`, `locked_test=60`):

| Run | Hardware / Precision | Accuracy | Macro F1 | Weighted F1 | Confusion Matrix | Missed Alerts | Notes |
|---|---|---:|---:|---:|---|---:|---|
| CPU Dry-Run Baseline | Local CPU (Naive Bayes) | `0.7333` | `0.7070` | `0.7568` | `[[31, 16], [0, 13]]` | `16` | Pipeline check only |
| **L1 Guardrail (`ModernBERT-large`)** | **Colab `NVIDIA L4` (`bf16`, no FP8)** | **`0.9667`** | **`0.9479`** | **`0.9656`** | **`[[47, 0], [2, 11]]`** | **`0`** | Epoch 1 best `val` loss; `4m 30s` session (`270s`); `128.03` CU balance remaining; `0` active runtimes |

> **Caveat:** This is a strictly **public CISA KEV + SigmaHQ smoke benchmark** (`600` rows, `locked_test n=60`), **not production proof**. It is not cleared for live SOC deployment without representative validation, independent security review, and hardening.

## CLI Usage (Local)

```bash
# 1. Deterministic SHA-256 grouped 80/10/10 splits
python3 -m data.build_splits --input records.jsonl --output-dir data/splits --group-key group_id

# 2. Normalize Sysmon, Zeek, or Suricata JSON/JSONL -> minimal OCSF JSONL
python3 -m telemetry.ocsf_normalizer --input events.jsonl --output ocsf.jsonl

# 3. Correlate OCSF events into a DuckDB time-window entity subgraph JSON
python3 -m telemetry.correlate_graph --input ocsf.jsonl --window-seconds 300 --seed 192.0.2.10 --output subgraph.json

# 4. Extract source-to-sink slices from semgrep --json output
python3 -m analysis.static_slice --input semgrep.json --repo-root . --output slices.json
```

## Local Verification

Requires Python 3.12+ with `duckdb`, `pytest`, and `ruff`:

```bash
find . -name '*.py' -not -path './.venv/*' -print0 | xargs -0 python3 -m py_compile
ruff check .
pytest -v
```
