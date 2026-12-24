# Independent Evidence Review: PqAI SHRINCS Notes (`PQ-02`)

**Status:** Independent offline evidence review (December 25, 2026). Not a cryptographic audit, not a signature implementation, not an endorsement, and not production authorization.
**Bounty reference:** `Solizardking/Crust#339`, Slot `PQ-02`
**Reviewed PqAI artifacts:** `Solizardking/pqai` `main` (PR #37 merged at `727ac86ea5c4c615253c7a59a4326213949d75e9`) and open PR #39 (`669404f43b7e111a843834ee0b445a557caae9e4`).
**AI disclosure:** Assisted by Gemini / Antigravity; all source pins, hashes, formulas, and negative controls were independently executed and verified against the pinned upstream files and local repository vectors.

---

## 1. Pinned Upstream Revision, Status & License Verification

| Field | PqAI Claim (`#37` / `#39`) | Independent Check | Verdict |
| --- | --- | --- | --- |
| Upstream PR | `bitcoin/bips#2407`, open | Verified `open`, head repo `SHRINCS/bips`, head SHA `19e39029f73ff8a1b096ec67798d8d9675955406` | **Confirmed** |
| Pinned commit | `19e39029f73ff8a1b096ec67798d8d9675955406` | Commit by `conduition` on `2026-12-18T20:47:27Z` (`docs: clarify stateless key-generation cost comparison`) | **Confirmed** |
| `bip-0363.md` SHA-256 | `23cbc91d65e6e42c0313cf5f304dd85a869c4a985e6213a3f74c7eb6984e5e1b` | Exact byte match (3,513 lines) | **Confirmed** |
| `bip-0363/docs/state.md` SHA-256 | *(not pinned in `#37` / `#39`)* | `d06abc0f17f6ff53b45d482ba86ab5730907bacb6b995faa9999543d9f81964e` (205 lines) | **Added pin** |
| Header metadata | `Status: Draft`, `Version: 0.2.0`, `Assigned: 2026-12-15` | Verified verbatim in `bip-0363.md` header (`BIP: 363`, `Layer: Applications`, `Type: Specification`) | **Confirmed** |
| License | `CC0-1.0 OR MIT` | Verified in both header (`License: CC0-1.0 OR MIT`) and Copyright section (`This document is licensed under either the CC0-1.0 or MIT license, at your option.`) | **Confirmed** |
| Security proof & stateless params | Security proof WIP; non-standard SLH-DSA params | Verified in Abstract & Overview (`github.com/SHRINCS/Security-Analysis` WIP; stateless budget reduced from $2^{64}$ to $2^{40}$, non-standard FIPS 205 parameter set) | **Confirmed** |

---

## 2. Independent Size & Constant Recalculation (Without `src/shrincs_sizes.py`)

All values below were derived from scratch in `scripts/verify_shrincs_evidence.py` directly from the normative parameter tables in `bip-0363.md` and cross-checked against all 21 embedded `<!-- CONST START ... -->` markers in the pinned specification.

### 2.1 Keys, Seed & Signature Sizes

| Quantity | Value (bytes) | Derivation from BIP 363 Parameters | Basis |
| --- | ---: | --- | --- |
| Public key (`shrincs_pubkey`) | **48** | `pk_seed(16) + sl_root(16) + sf_root(16)` | `published` & `calculated` |
| Random seed (`seed`) | **48** | `sk_seed(16) + sk_prf(16) + pk_seed(16)` (plus 2 B `sf_structure`) | `published` & `calculated` |
| Secret key (`shrincs_seckey`) | **82** | `seed(48) + sl_root(16) + sf_structure(2) + sf_root(16)` | `published` & `calculated` |
| Stateful sig min (`d = 1`) | **548** | `1(ind) + 16(R) + 1(idx) + (2 + 32*16 + 1*16)` | `published` & `calculated` |
| Stateful sig max (`d = 255`) | **4,615** | `1(ind) + 16(R) + 4(idx) + (2 + 32*16 + 255*16)` | `published` & `calculated` |
| Stateless SLH-DSA inner sig (`SPHX_SIGNATURE_SIZE`) | **5,776** | `16(R) + 16*10*(13+1) [FORS=2240] + 5*(35*16 + 9*16) [HT=3520]` | `published` & `calculated` |
| Stateless SHRINCS sig (`SHRINCS_SL_SIGNATURE_SIZE`) | **5,777** | `1(ind=255) + 5776` | `published` & `calculated` |

### 2.2 Stateful Leaf-Depth Formula & Solana Size Boundaries

For any valid leaf depth $d \in [1, 255]$:

$$\text{sig\_len}(d) = 1 + 16 + \left\lceil \frac{\min(d, 32)}{8} \right\rceil + 2 + 512 + 16d$$

| Solana Boundary Model | Limit (B) | Max Stateful Depth $d$ | Payload / Tx at $d$ (B) | At $d+1$ (B) | Basis |
| --- | ---: | ---: | ---: | ---: | --- |
| Legacy packet (`pk + sig` only, matching PR #39) | 1,232 | **40** | 1,223 (`48 + 1175`) | 1,239 (overflow) | `calculated` |
| Transaction v1 (`pk + sig` only, matching PR #39) | 4,096 | **219** | 4,087 (`48 + 4039`) | 4,103 (overflow) | `calculated` |
| Minimal legacy tx (1 Ed25519 sig, 2 accts, 1 ix, 171 B overhead) | 1,232 | **29** | 1,218 (`171 + 48 + 999`) | 1,234 (overflow) | `calculated` |
| Stateless recovery sig alone (`5,777` B) | 1,232 / 4,096 | **None** | Exceeds both limits | Exceeds both limits | `calculated` |

*Note on UXMSS vs BXMSS:* Under UXMSS, leaf depth $d \le 29$ corresponds to at most **29 stateful signatures** before a legacy transaction overflows. Under BXMSS, depth $d$ gives $2^d$ signatures, but keygen/signing cost scales as $2^d$ WOTS+C public keys (e.g., BXMSS depth 20 already requires `547,649,022` SHA-256 compressions per BIP 363's published table).

---

## 3. Comparison: SHRINCS vs ML-DSA-44 vs SLH-DSA-SHA2-128s

Every figure below is explicitly labeled as `published`, `calculated`, or `measured` with its source.

| Dimension | SHRINCS (BIP 363 v0.2.0) | ML-DSA-44 (FIPS 204) | SLH-DSA-SHA2-128s (FIPS 205) |
| --- | --- | --- | --- |
| **Standard status** | **Draft BIP** (`bitcoin/bips#2407`, v0.2.0, 2026-12-15); **not** NIST/IETF standardized (`published`: `bip-0363.md`) | **Final NIST Standard** (`published`: NIST FIPS 204, Aug 13, 2024) | **Final NIST Standard** (`published`: NIST FIPS 205, Aug 13, 2024) |
| **Security target & family** | Target NIST Cat. 1 (128-bit classical / 64-bit quantum), hash-only (SHA-256); proof WIP (`published`: `bip-0363.md`) | NIST Cat. 2, Module-LWE / Module-SIS lattice (`published`: FIPS 204 Table 1) | NIST Cat. 1, hash-only (SHA-256) (`published`: FIPS 205 Table 2) |
| **Public key (B)** | **48** (`published` & `calculated`: `bip-0363.md`) | **1,312** (`published`: FIPS 204 Table 2; `measured`: `vectors/pq-signatures-v1.json`) | **32** (`published`: FIPS 205 Table 2; `calculated`: $2n$; `measured`: `vectors/pq-signatures-v1.json`) |
| **Secret key (B)** | **82** (`published` & `calculated`: `bip-0363.md`); seed = **48** + 2 B `sf_structure` | **2,560** (`published`: FIPS 204 Table 2); seed $\xi$ = **32** | **64** (`published`: FIPS 205 Table 2; `calculated`: $4n$); seed = **48** ($3n$) |
| **Signature (B)** | **548–4,615** stateful; **5,777** stateless (`published` & `calculated`: `bip-0363.md`) | **2,420** (`published`: FIPS 204 Table 2; `measured`: `vectors/pq-signatures-v1.json`) | **7,856** (`published`: FIPS 205 Table 2; `calculated`: $16(1+14\cdot 13+63+7\cdot 35)$; `measured`: `vectors/pq-signatures-v1.json`) |
| **`pk + sig` (B)** | **596–4,663** stateful; **5,825** stateless (`calculated`) | **3,732** (`calculated`) | **7,888** (`calculated`) |
| **BIP 363 min `pk + sig` ratio** | `1.00x` baseline (`596` B) | `6.26x` larger than SHRINCS min (`calculated`: `3732 / 596 = 6.2617`) | `13.23x` larger than SHRINCS min (`calculated`: `7888 / 596 = 13.2349`) |
| **Fits 4,096 B v1 tx (`pk + sig` alone)** | Stateful `d <= 219`: Yes; Stateful `d >= 220` & Stateless recovery: **No** (`calculated`) | **Yes** (`3,732 <= 4,096`, `calculated`) | **No** (`7,888 > 4,096`, `calculated`) |
| **Signer state** | **Hybrid stateful/stateless.** Stateful FXMSS requires a strict monotonic persistent counter; reusing a counter for distinct `(message, ctx)` breaks unforgeability (`published`: `bip-0363.md`) | **Stateless.** No persistent counter (`published`: FIPS 204) | **Stateless** up to $2^{64}$ signatures per key (`published`: FIPS 205) |
| **Seed-only recovery** | Restoring from 48 B seed + 2 B `sf_structure` **MUST** refuse stateful signing and fall back to **5,777 B** stateless sig (`published`: `bip-0363.md`), which breaks single-tx Solana recovery | Restores deterministically from 32 B $\xi$; **no size penalty** (`2,420` B) (`published`: FIPS 204) | Restores deterministically from 48 B seed; **no size penalty** (`7,856` B) (`published`: FIPS 205) |
| **Reference timing in `pqai`** | **Not measured** (BIP 363 publishes SHA-256 compression counts only: 255–509 stateful verify, 467–2,792 stateless verify) | `0.2 ms` keygen, `0.2 ms` sign, `109 µs` verify (`measured`: `docs/POST-QUANTUM-PLAN.md`, 1 Xeon vCPU, orientation only) | `21 ms` keygen, `166 ms` sign, `156 µs` verify (`measured`: `docs/POST-QUANTUM-PLAN.md`, 1 Xeon vCPU, orientation only) |

---

## 4. What a Wallet or Hardware Signer Must Show About Saved State

Before anyone can rely on SHRINCS's stateful path in a wallet or hardware signer, the implementation must provide auditable, testable evidence across all of the following requirements (grounded in `bip-0363.md` "On Managing State" and `bip-0363/docs/state.md`):

1. **Rollback-resistant primary storage:** Evidence that state counters (or a Merkle commitment root to offloaded counters) live in hardware-enforced monotonic / rollback-resistant non-volatile memory (e.g., Secure Element or TPM NV counter), **not** ordinary filesystems, SQLite, cloud sync, RAM, or on-chain storage alone.
2. **Strict store-then-sign ordering:** Proof and fault-injection test evidence that the incremented counter (or exhaustion flag) is durably committed and flushed to **all** configured storage sites *before* invoking WOTS+C / FXMSS signing — preventing local side-channel or crash-window signature leaks at an uncommitted counter.
3. **Crash & power-loss atomicity:** Power-cut / torn-write tests showing that an interrupted counter update either leaves the counter advanced (wasting one leaf safely) or marks state uncertain and forces stateless fallback — never rolling back to a previously signed counter.
4. **Backup/restore lockout:** Proof that restoring a wallet from a static seed backup or snapshot **cannot** silently re-enable stateful signing; restored instances must treat state as lost/uncertain and permanently refuse the stateful path (`state_ctr = None`) for that key unless an authenticated, rollback-proof state record proves otherwise.
5. **Single-writer & clone prevention:** Mutual exclusion preventing concurrent signing calls against the same key, and device/storage binding preventing two cloned instances from sharing a secret key with independent counters.
6. **Exhaustion handling at boundary:** Evidence that when signing with the last usable counter in the FXMSS tree or supported counter range, exhaustion is durably recorded *before* computing that final stateful signature, and all subsequent calls pass `None` (stateless path).
7. **Offloaded state integrity & redundancy (if applicable):** If counters are offloaded to an untrusted host (Merkle state tree) or replicated across $n$ media, evidence of authenticated encryption / MAC binding per keypair, verification of opening proofs against the device's non-volatile root, and conflict resolution that selects the highest *authenticated* counter (with authenticated exhaustion taking precedence) or falls back to stateless.
8. **Stateless fault-injection countermeasures:** Per BIP 363 "Usage Risks: Computation Faults", evidence that the stateless fallback path defends against computation faults during hypertree signing (e.g., recomputing intermediate XMSS roots twice or checking against cached copies), since verifying the output signature does **not** detect a fault-induced WOTS-TW reuse.
9. **Recovery-path end-to-end viability:** For Solana specifically, a concrete, tested protocol for executing a `5,777`-byte stateless recovery signature (since it exceeds both 1,232 B and 4,096 B limits) — otherwise "recovery" is non-functional on-chain.

---

## 5. Mistakes, Omissions & Caveats Found in PqAI's SHRINCS Notes (`#37` / `#39`)

Every factual claim in `docs/SHRINCS-RESEARCH.md` (both merged `#37` and open `#39`) was checked against the pinned specification and this repository. **No arithmetic errors were found** in the four quoted sizes (`48`, `548`, `4,615`, `5,777`), the SHA-256 hash, the license, or PR #39's `pk + sig` depth bounds (`40` and `219`). However, the following **material omissions and caveats** were identified:

| # | Finding | Where in PqAI | Impact / Correction |
| --- | --- | --- | --- |
| 1 | **Secret key (`82` B) and seed (`48` B + `2` B `sf_structure`) sizes omitted** | `docs/SHRINCS-RESEARCH.md` size table (`#37` & `#39`) | Complete key-storage and comparison tables should include `sk = 82 B` and `seed = 48 B + 2 B sf_structure` alongside `pk = 48 B`. |
| 2 | **Legacy Solana transaction overhead lowers usable depth from 40 to 29** | `docs/SHRINCS-RESEARCH.md` (`#39`) notes overhead qualitatively only | Under `pqai`'s minimal legacy tx model (`1` Ed25519 sig, `2` accounts, `1` instruction = `171` B overhead), max stateful depth drops from **40** to **29** (`1,218 B <= 1,232 B`; depth `30` is `1,234 B`). |
| 3 | **Missing BIP 363 security caveat: no BUFF / Message-Bound Signatures (MBS)** | `docs/SHRINCS-RESEARCH.md` (`#37` & `#39`) | BIP 363 explicitly warns that SHRINCS lacks MBS: a malicious signer can produce one signature valid for two different messages in $\approx 2^{70}$ SHA-256 compressions. Protocols must not treat a SHRINCS signature as a unique commitment to one message. |
| 4 | **Missing BIP 363 security caveat: stateless computation-fault forgery risk** | `docs/SHRINCS-RESEARCH.md` (`#37` & `#39`) | BIP 363 explicitly warns that a computation fault during stateless signing can permit forgery even though the resulting signature passes verification (and `opt_rand` does not mitigate it). |
| 5 | **Supplemental state guide (`bip-0363/docs/state.md`) not pinned** | `docs/SHRINCS-RESEARCH.md` (`#37` & `#39`) | `bip-0363.md` delegates practical state-management guidance to `state.md`; pinning its SHA-256 (`d06abc0f...`) ensures future reviews reference the exact same state requirements. |
| 6 | **Security-category mismatch in ML-DSA-44 comparison** | `docs/SHRINCS-RESEARCH.md` (`#37` & `#39`) | ML-DSA-44 targets **NIST Category 2**, whereas SHRINCS and SLH-DSA-SHA2-128s target **NIST Category 1**. Size comparisons should note this difference explicitly (as BIP 363 itself does in Motivation). |

---

## 6. Reproducible Verification Commands

Run offline (checks all derived constants, FIPS 205 SLH-DSA-SHA2-128s derivation, Solana limits, `vectors/pq-signatures-v1.json`, and 7 negative controls):

```sh
python3 scripts/verify_shrincs_evidence.py && \
python3 -m unittest tests/test_shrincs_evidence_review.py -v && \
python3 -m unittest discover -s tests && \
shasum -a 256 docs/SHRINCS-EVIDENCE-REVIEW.md scripts/verify_shrincs_evidence.py tests/test_shrincs_evidence_review.py
```

To also verify the pinned upstream `bip-0363.md` and `state.md` files (downloaded at commit `19e39029f73ff8a1b096ec67798d8d9675955406`):

```sh
python3 scripts/verify_shrincs_evidence.py \
  --bip363 /path/to/bip-0363.md \
  --state-md /path/to/state.md
```

---

## 7. Scope Limits & Non-Claims

- **Offline & synthetic only:** No signature implementation, key generation, new scheme ID, registry modification, transaction staging, or deployment.
- **No cryptographic audit or proof:** Parameter/size verification and source review do not establish cryptographic security, implementation correctness, or production readiness.
- **No endorsement:** This document does not claim endorsement by the Solana Foundation, Anza, Bitcoin developers, or SHRINCS authors.
