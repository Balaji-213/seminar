# Experiment Plan & Results Outline

This plan is tailored to the uploaded project (**Final_seminar_2/Standard/**; scripts: `Check_1.py`, `Check_2.py`, `latin_test_final_balaji.py`, `benchmark_one_kem_new_dev.py`, `benchmark_final_maincode_balaji.py`). It assumes a machine with Python 3.10+, `liboqs-python` (`oqs`) and `cryptography` installed.

---

## 1) Experiment Setup

### Hardware/OS
- CPU: (fill in) e.g., 8‑core x86_64
- RAM: (fill in) e.g., 16 GB
- OS: Ubuntu 22.04 (kernel (fill in))

### Software
- Python 3.10+
- `liboqs-python` (oqs) built with Kyber and Dilithium enabled
- `cryptography` for ECDH baselines
- `numpy`, `pandas`, `matplotlib` (for plotting results)

### Datasets
- No external datasets required.

### Repro checklist
```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -U pip setuptools wheel
pip install oqs cryptography numpy pandas matplotlib
```

---

## 2) Performance Metrics

- **Runtime** (s): total and per‑phase (keygen, encaps/decaps, AEAD encrypt/decrypt, signature verify).
- **Throughput**: encaps/decaps per second.
- **Scalability**: runtime vs. group size (v), per‑user work vs. v.
- **Communication cost** (bytes): pk sizes, ciphertext sizes, signature sizes; total bytes per participant/session.
- **Correctness rate**: fraction with matching shared secrets.
- **Authentication success/failure**: signature verification pass rate; tamper‑detection rate.
- **Overhead vs. ECC**: speedup/slowdown factor compared to ECDH baseline.

---

## 3) Result Analysis (What to run & what to show)

### A. Authenticated KEM star-topology (Check_1.py)
**Goal:** Show correctness + low overhead for initiator-mediated group establishment.
**Command:**
```bash
python Final_seminar_2/Standard/Check_1.py
```
**Collect:**
- Number of members (m), total time, encaps time, initiator processing time.
- Verified signatures, matched secrets.
- (Optional) add counters for bytes: Kyber ct size, Dilithium sig size, per-member payload.
**Plots/Tables:**
- Table: m vs total time; verified/matched counts.
- Plot: total time vs m (m ∈ {8,16,32,64,128}).

### B. SBIBD‑based Group KA (Check_2.py)
**Goal:** Demonstrate distributed block-based establishment with PQ KEM + AEAD + signatures.
**Command:**
```bash
python Final_seminar_2/Standard/Check_2.py --k 7 --kem Kyber --sig Dilithium
```
(**v = k^2 + k + 1** participants. Try k ∈ {3,5,7,9}.)
**Collect:**
- #blocks = v, block size = k+1; KEM ops per participant.
- Total runtime; per-participant runtime.
- Bytes sent per participant (sum of KEM ct + AES‑GCM overhead + Dilithium sig).
**Plots/Tables:**
- Plot: total time vs v; per‑user time vs v.
- Table: communication cost per participant.
**Security checks:**
- Flip one byte in a signed tuple → expect signature verify fail → decap not attempted.

### C. Latin‑Square LBLS‑KA (latin_test_final_balaji.py)
**Goal:** Evaluate Shen et al.'s Latin‑Square scheme instantiated with standardized PQ primitives.
**Command:**
```bash
python Final_seminar_2/Standard/latin_test_final_balaji.py --t 10 --virtual 0
```
(Use t ∈ {8,16,32}; with/without virtual users to square the matrix.)
**Collect:**
- Total runtime; per‑round costs if exposed.
- KEM/AEAD/signature counts per user.
- Communication bytes per user.
**Plots/Tables:**
- Plot: runtime vs t; per‑user operations vs t (should grow ~O(log n) or O(t) depending on mapping).
- Bar chart: bytes per user for LBLS‑KA vs SBIBD vs Star.

### D. Baselines & One‑to‑one (benchmark_one_kem_new_dev.py, benchmark_final_maincode_balaji.py)
**Goal:** Compare ECDH vs Kyber (and other KEMs if enabled) for simple pairwise sessions.
**Command:**
```bash
python Final_seminar_2/Standard/benchmark_one_kem_new_dev.py --users 100
```
**Collect:**
- ECC total time vs Kyber total time; factor of speedup.
- If supported, add other KEMs (e.g., ML-KEM-512/768/1024) and record keygen/encap/decap timings.

---

## 4) Scalability Analysis

- **Star (Check_1):** Initiator work grows O(m) for KEM decaps and signature verifications. Members are O(1).
- **SBIBD (Check_2):** v = k^2+k+1; per‑user blocks ≈ k+1 ⇒ per‑user KEM ops ≈ O(k) ≈ O(√v). Expect reduced initiator bottleneck vs Star.
- **LBLS‑KA (Latin):** Work per user follows the Latin‑square structure; with virtual padding to nearest square, per‑user ops grow sub‑linearly compared to Star for comparable v.
- **Memory/Communication:** Track bytes stored/sent per user; expect signatures dominate payload for small v.

Include curves:
- Total runtime vs participants (log‑scale v).
- Per‑user ops vs v for the three schemes.
- Bytes per user vs v.

---

## 5) Comparison Study (What to report)

**Schemes:**
- Star Auth-KEM (Kyber + Dilithium + AES‑GCM).
- SBIBD‑based block KA (Kyber + Dilithium + AES‑GCM).
- Latin‑Square LBLS‑KA (Kyber + optional ECC hybrid).
- Baseline ECDH and one‑to‑one Kyber.

**Criteria & Expected Trends:**
- **Runtime:** SBIBD and LBLS reduce hotspot at the initiator; total time scales better than Star for large v.
- **Comm. cost:** Star has smallest control overhead but concentrated load; SBIBD/LBLS spread cost, total bytes similar or slightly higher due to signatures per block.
- **Security:** All provide post‑quantum confidentiality; authenticated variants prevent MitM (signature checks).
- **Ease of deployment:** Star simplest; SBIBD/LBLS require coordination (block assignments / Latin index).

---

## Implementation Notes (instrumentation you can copy‑paste)

Add byte counters around ciphertext/signature emission:
```python
bytes_sent += len(ct) + len(nonce) + len(wrapped) + len(sig)
```

Time specific phases:
```python
t0=time.time(); ...; t1=time.time(); phase_times['encap']+=t1-t0
```

Expose flags to vary sizes:
```bash
python Check_2.py --k 7 --kem Kyber --sig Dilithium --tamper 1
python Check_1.py --members 128 --tamper 1
```
(If flags aren’t present, add argparse with sensible defaults.)

---

## Result Tables (templates)

### Table 1 — Star Auth-KEM
| m | total_time (s) | encap_time (s) | initiator_time (s) | verified | matched | bytes/member |
|---|----------------|----------------|--------------------|---------|---------|--------------|

### Table 2 — SBIBD
| v | k | total_time (s) | per_user_time (s) | KEM_ops/user | bytes/user |
|---|---|----------------|-------------------|--------------|------------|

### Table 3 — Latin LBLS
| t | total_users | total_time (s) | ops/user | bytes/user |
|---|-------------|----------------|---------|------------|

### Table 4 — Baselines
| users | ECC_total (s) | Kyber_total (s) | speedup |
|-------|---------------|-----------------|---------|

---

## Plots (suggested)
1. Runtime vs participants (Star, SBIBD, LBLS).
2. Per‑user operations vs v (Star, SBIBD, LBLS).
3. Bytes per user comparison.
4. ECC vs Kyber total time bar chart.
