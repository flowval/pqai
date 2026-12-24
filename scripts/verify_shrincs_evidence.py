#!/usr/bin/env python3
"""Independent SHRINCS (BIP 363 v0.2.0) evidence & size verifier for PQ-02.

Written from scratch directly from BIP 363 (pinned commit
19e39029f73ff8a1b096ec67798d8d9675955406), NIST FIPS 204, and NIST FIPS 205.
Does NOT import or reuse `src/shrincs_sizes.py` or `src/pqai_budget.py`.
Implements no cryptography, holds no keys, and performs no signing/verification.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import math
import re
import sys
from pathlib import Path
from typing import Dict, List, Optional, Tuple

PINNED_COMMIT = "19e39029f73ff8a1b096ec67798d8d9675955406"
PINNED_BIP363_SHA256 = (
    "23cbc91d65e6e42c0313cf5f304dd85a869c4a985e6213a3f74c7eb6984e5e1b"
)
PINNED_STATE_MD_SHA256 = (
    "d06abc0f17f6ff53b45d482ba86ab5730907bacb6b995faa9999543d9f81964e"
)

# --- BIP 363 v0.2.0 normative parameters (published) ---
N_BYTES = 16
WOTS_C_CHAIN_BITS = 4
WOTS_C_CHAIN_COUNT = 32
FXMSS_HEIGHT = 255
BXMSS_MAX_DEPTH = 32
FXMSS_INDEX_BITS = 32

WOTS_TW_CHAIN_BITS = 4
SPHX_LAYER_COUNT = 5
SPHX_XMSS_HEIGHT = 9
SPHX_FORS_HEIGHT = 13
SPHX_FORS_COUNT = 10

# --- Solana transaction size limits (published) ---
SOLANA_LEGACY_PACKET_BYTES = 1232
SOLANA_V1_TX_BYTES = 4096


def cdiv(num: int, den: int) -> int:
    if den <= 0:
        raise ValueError("denominator must be positive")
    return (num + den - 1) // den


def derive_shrincs_constants() -> Dict[str, int]:
    """Derive all BIP 363 stateful, stateless, and key/seed byte sizes."""
    # Key and seed sizes (BIP 363: SHRINCS Keys)
    pk_bytes = 3 * N_BYTES  # pk_seed || sl_root || sf_root = 48
    seed_bytes = 3 * N_BYTES  # sk_seed || sk_prf || pk_seed = 48
    sf_structure_bytes = 2  # tree_shape (1) || tree_depth (1)
    sk_bytes = seed_bytes + N_BYTES + sf_structure_bytes + N_BYTES  # 82

    # Stateful constants
    wots_c_chains_size = WOTS_C_CHAIN_COUNT * N_BYTES
    wots_c_const_sum = cdiv(
        (WOTS_C_CHAIN_COUNT - 1) * (2**WOTS_C_CHAIN_BITS - 1)
        + 2**WOTS_C_CHAIN_BITS
        - 2 ** (WOTS_C_CHAIN_BITS * WOTS_C_CHAIN_COUNT - 128),
        2,
    )
    fxmss_sig_min = 2 + wots_c_chains_size + N_BYTES
    fxmss_sig_max = 2 + wots_c_chains_size + N_BYTES * FXMSS_HEIGHT
    shrincs_sf_min = 1 + N_BYTES + 1 + fxmss_sig_min
    shrincs_sf_max = (
        1 + N_BYTES + cdiv(FXMSS_INDEX_BITS, 8) + fxmss_sig_max
    )

    # Stateless constants (non-standard SLH-DSA parameter set)
    wots_tw_len1 = cdiv(128, WOTS_TW_CHAIN_BITS)
    wots_tw_csum_max = wots_tw_len1 * (2**WOTS_TW_CHAIN_BITS - 1)
    wots_tw_len2 = cdiv(wots_tw_csum_max.bit_length(), WOTS_TW_CHAIN_BITS)
    wots_tw_len = wots_tw_len1 + wots_tw_len2
    wots_tw_chains_size = wots_tw_len * N_BYTES
    sphx_xmss_sig_size = wots_tw_chains_size + N_BYTES * SPHX_XMSS_HEIGHT
    hypertree_sig_size = SPHX_LAYER_COUNT * sphx_xmss_sig_size
    fors_digest_size = cdiv(SPHX_FORS_COUNT * SPHX_FORS_HEIGHT, 8)
    fors_sig_size = N_BYTES * SPHX_FORS_COUNT * (SPHX_FORS_HEIGHT + 1)
    sphx_sig_size = N_BYTES + fors_sig_size + hypertree_sig_size
    shrincs_sl_sig_size = 1 + sphx_sig_size
    sphx_tree_index_bits = SPHX_XMSS_HEIGHT * (SPHX_LAYER_COUNT - 1)
    sphx_digest_tree_index_size = cdiv(sphx_tree_index_bits, 8)
    sphx_digest_leaf_index_size = cdiv(SPHX_XMSS_HEIGHT, 8)
    sphx_total_h = SPHX_LAYER_COUNT * SPHX_XMSS_HEIGHT
    sphx_digest_prefix_size = (
        fors_digest_size
        + sphx_digest_tree_index_size
        + sphx_digest_leaf_index_size
    )

    return {
        "SHRINCS_PUBLIC_KEY_SIZE": pk_bytes,
        "SHRINCS_SEED_SIZE": seed_bytes,
        "SHRINCS_SF_STRUCTURE_SIZE": sf_structure_bytes,
        "SHRINCS_SECRET_KEY_SIZE": sk_bytes,
        "WOTS_C_CHAINS_SIZE": wots_c_chains_size,
        "WOTS_C_CONSTANT_SUM": wots_c_const_sum,
        "FXMSS_SIGNATURE_SIZE_MIN": fxmss_sig_min,
        "FXMSS_SIGNATURE_SIZE_MAX": fxmss_sig_max,
        "SHRINCS_SF_SIGNATURE_SIZE_MIN": shrincs_sf_min,
        "SHRINCS_SF_SIGNATURE_SIZE_MAX": shrincs_sf_max,
        "WOTS_TW_CHAIN_COUNT1": wots_tw_len1,
        "WOTS_TW_CHECKSUM_MAX": wots_tw_csum_max,
        "WOTS_TW_CHAIN_COUNT2": wots_tw_len2,
        "WOTS_TW_CHAIN_COUNT": wots_tw_len,
        "WOTS_TW_CHAINS_SIZE": wots_tw_chains_size,
        "SPHX_XMSS_SIGNATURE_SIZE": sphx_xmss_sig_size,
        "HYPERTREE_SIGNATURE_SIZE": hypertree_sig_size,
        "FORS_DIGEST_SIZE": fors_digest_size,
        "FORS_SIGNATURE_SIZE": fors_sig_size,
        "SPHX_SIGNATURE_SIZE": sphx_sig_size,
        "SHRINCS_SL_SIGNATURE_SIZE": shrincs_sl_sig_size,
        "SPHX_TREE_INDEX_BITS": sphx_tree_index_bits,
        "SPHX_DIGEST_TREE_INDEX_SIZE": sphx_digest_tree_index_size,
        "SPHX_DIGEST_LEAF_INDEX_SIZE": sphx_digest_leaf_index_size,
        "SPHX_TOTAL_HEIGHT": sphx_total_h,
        "SPHX_DIGEST_PREFIX_SIZE": sphx_digest_prefix_size,
    }


def shrincs_stateful_sig_size(leaf_depth: int) -> int:
    """Exact stateful SHRINCS signature byte length at a given leaf depth."""
    if not (1 <= leaf_depth <= FXMSS_HEIGHT):
        raise ValueError(f"leaf_depth must be in 1..{FXMSS_HEIGHT}, got {leaf_depth}")
    leaf_index_size = cdiv(min(leaf_depth, FXMSS_INDEX_BITS), 8)
    fxmss_sig = 2 + (WOTS_C_CHAIN_COUNT * N_BYTES) + leaf_depth * N_BYTES
    return 1 + N_BYTES + leaf_index_size + fxmss_sig


def derive_fips205_slh_dsa_sha2_128s() -> Dict[str, int]:
    """Derive SLH-DSA-SHA2-128s sizes from NIST FIPS 205 Table 2 parameters."""
    n, h, d, h_prime, a, k, lg_w = 16, 63, 7, 9, 12, 14, 4
    assert h == d * h_prime
    w = 2**lg_w
    len1 = cdiv(8 * n, lg_w)
    len2 = math.floor(math.log2(len1 * (w - 1)) / lg_w) + 1
    total_len = len1 + len2
    sig_bytes = n * (1 + k * (a + 1) + h + d * total_len)
    return {
        "n": n,
        "h": h,
        "d": d,
        "h_prime": h_prime,
        "a": a,
        "k": k,
        "lg_w": lg_w,
        "len1": len1,
        "len2": len2,
        "len": total_len,
        "public_key_bytes": 2 * n,
        "secret_key_bytes": 4 * n,
        "seed_bytes": 3 * n,
        "signature_bytes": sig_bytes,
    }


def minimal_legacy_solana_tx_overhead(payload_len: int) -> int:
    """Overhead bytes for a minimal legacy Solana tx (1 sig, 2 accounts, 1 ix)."""
    # 1 (sig_cnt) + 64 (sig) + 3 (header) + 1 (acct_cnt) + 64 (2 accts)
    # + 32 (blockhash) + 1 (ix_cnt) + 1 (prog_idx) + 1 (acct_idx_cnt)
    # + 1 (acct_idx) + compact_u16(payload_len)
    if payload_len < 0x80:
        cu16 = 1
    elif payload_len < 0x4000:
        cu16 = 2
    else:
        cu16 = 3
    return 1 + 64 + 3 + 1 + 64 + 32 + 1 + 1 + 1 + 1 + cu16


def max_stateful_depth_for_limit(limit: int, include_pk: bool = True, legacy_tx_overhead: bool = False) -> int:
    pk = 3 * N_BYTES if include_pk else 0
    best = 0
    for d in range(1, FXMSS_HEIGHT + 1):
        payload = pk + shrincs_stateful_sig_size(d)
        total = payload + (minimal_legacy_solana_tx_overhead(payload) if legacy_tx_overhead else 0)
        if total <= limit:
            best = d
    return best


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def check_bip363_file(bip_path: Path, derived: Dict[str, int]) -> Dict[str, object]:
    """Verify SHA-256, header metadata, license, and embedded CONST markers."""
    actual_sha = sha256_file(bip_path)
    text = bip_path.read_text(encoding="utf-8")

    if actual_sha != PINNED_BIP363_SHA256:
        raise ValueError(
            f"bip-0363.md SHA-256 mismatch: got {actual_sha}, expected {PINNED_BIP363_SHA256}"
        )

    header_checks = {
        "BIP": "363",
        "Status": "Draft",
        "Type": "Specification",
        "Assigned": "2026-12-15",
        "License": "CC0-1.0 OR MIT",
        "Version": "0.2.0",
    }
    for key, expected in header_checks.items():
        m = re.search(rf"^\s*{re.escape(key)}:\s*(.+?)\s*$", text, re.MULTILINE)
        if not m or m.group(1) != expected:
            got = m.group(1) if m else None
            raise ValueError(f"Header {key} mismatch: got {got!r}, expected {expected!r}")

    if "This document is licensed under either the CC0-1.0 or MIT license, at your option." not in text:
        raise ValueError("Copyright section license statement not found")

    # Parse all <!-- CONST START NAME -->VALUE<!-- CONST END NAME --> markers
    pattern = re.compile(
        r"<!--\s*CONST START\s+([A-Z0-9_]+)\s*-->([^<]+)<!--\s*CONST END\s+\1\s*-->"
    )
    found_consts: Dict[str, str] = {}
    for name, val in pattern.findall(text):
        val = val.strip()
        if name in found_consts and found_consts[name] != val:
            raise ValueError(f"Inconsistent CONST {name} in bip-0363.md: {found_consts[name]} vs {val}")
        found_consts[name] = val

    checked_consts: Dict[str, int] = {}
    for name, expected_int in derived.items():
        if name in found_consts:
            actual_int = int(found_consts[name])
            if actual_int != expected_int:
                raise ValueError(
                    f"Constant {name} mismatch: bip-0363.md has {actual_int}, derived {expected_int}"
                )
            checked_consts[name] = actual_int

    # Also verify BIP 363's two size ratios (pk+sig comparisons)
    slh_ratio = (32 + 7856) / (derived["SHRINCS_PUBLIC_KEY_SIZE"] + derived["SHRINCS_SF_SIGNATURE_SIZE_MIN"])
    ml_ratio = (1312 + 2420) / (derived["SHRINCS_PUBLIC_KEY_SIZE"] + derived["SHRINCS_SF_SIGNATURE_SIZE_MIN"])
    if f"{slh_ratio:.2f}" != found_consts.get("SLH_DSA_128S_SIZE_RATIO"):
        raise ValueError(f"SLH_DSA_128S_SIZE_RATIO mismatch: {slh_ratio:.2f}")
    if f"{ml_ratio:.2f}" != found_consts.get("ML_DSA_SIZE_RATIO"):
        raise ValueError(f"ML_DSA_SIZE_RATIO mismatch: {ml_ratio:.2f}")

    return {
        "sha256": actual_sha,
        "header_verified": header_checks,
        "matched_spec_constants": len(checked_consts),
        "slh_dsa_128s_size_ratio_checked": round(slh_ratio, 2),
        "ml_dsa_44_size_ratio_checked": round(ml_ratio, 2),
    }


def check_repo_vectors(vectors_path: Path) -> Dict[str, Dict[str, int]]:
    """Cross-check measured lengths in vectors/pq-signatures-v1.json."""
    data = json.loads(vectors_path.read_text(encoding="utf-8"))
    out: Dict[str, Dict[str, int]] = {}
    for entry in data.get("entries", []):
        name = entry["scheme_name"]
        pk_len = len(bytes.fromhex(entry["public_key_hex"]))
        sig_len = len(bytes.fromhex(entry["signature_hex"]))
        if pk_len != entry["public_key_len"] or sig_len != entry["signature_len"]:
            raise ValueError(f"Vector hex length mismatch for {name}")
        out[name] = {"public_key_bytes": pk_len, "signature_bytes": sig_len}
    return out


def run_negative_controls(derived: Dict[str, int]) -> List[Dict[str, object]]:
    """Verify failure modes are caught cleanly."""
    controls: List[Dict[str, object]] = []

    # 1. Invalid leaf depths (0 and 256) must raise ValueError
    for bad_depth in (0, 256):
        try:
            shrincs_stateful_sig_size(bad_depth)
            raise AssertionError(f"Depth {bad_depth} was not rejected")
        except ValueError:
            controls.append({"control": f"reject_depth_{bad_depth}", "passed": True})

    # 2. Stateless vs stateful length disjointness invariant
    disjoint = derived["SHRINCS_SF_SIGNATURE_SIZE_MAX"] < derived["SHRINCS_SL_SIGNATURE_SIZE"]
    assert disjoint, "Stateful max must stay strictly below stateless signature size"
    controls.append({"control": "stateful_max_lt_stateless", "passed": disjoint})

    # 3. Recovery signature exceeds both Solana limits
    sl = derived["SHRINCS_SL_SIGNATURE_SIZE"]
    exceeds_both = sl > SOLANA_LEGACY_PACKET_BYTES and sl > SOLANA_V1_TX_BYTES
    assert exceeds_both
    controls.append({"control": "stateless_exceeds_solana_limits", "passed": exceeds_both})

    # 4. Boundary depth+1 overflows each Solana limit
    for label, limit, overhead, expected_max in (
        ("packet_pk_sig", SOLANA_LEGACY_PACKET_BYTES, False, 40),
        ("v1_pk_sig", SOLANA_V1_TX_BYTES, False, 219),
        ("legacy_minimal_tx", SOLANA_LEGACY_PACKET_BYTES, True, 29),
    ):
        d = max_stateful_depth_for_limit(limit, include_pk=True, legacy_tx_overhead=overhead)
        assert d == expected_max, f"{label}: got {d}, expected {expected_max}"
        next_payload = 48 + shrincs_stateful_sig_size(d + 1)
        next_total = next_payload + (minimal_legacy_solana_tx_overhead(next_payload) if overhead else 0)
        assert next_total > limit
        controls.append({"control": f"overflow_at_{label}_depth_{d+1}", "passed": True})

    return controls


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Independent SHRINCS PQ-02 evidence verifier")
    parser.add_argument("--bip363", type=Path, default=None, help="Optional local path to pinned bip-0363.md")
    parser.add_argument("--state-md", type=Path, default=None, help="Optional local path to pinned state.md")
    parser.add_argument(
        "--vectors",
        type=Path,
        default=Path("vectors/pq-signatures-v1.json"),
        help="Path to pqai vectors/pq-signatures-v1.json",
    )
    parser.add_argument("--json", action="store_true", help="Emit JSON summary")
    args = parser.parse_args(argv)

    derived = derive_shrincs_constants()
    slh_128s = derive_fips205_slh_dsa_sha2_128s()
    controls = run_negative_controls(derived)

    # Sanity-check exact min/max boundaries match depth formula
    assert shrincs_stateful_sig_size(1) == derived["SHRINCS_SF_SIGNATURE_SIZE_MIN"] == 548
    assert shrincs_stateful_sig_size(255) == derived["SHRINCS_SF_SIGNATURE_SIZE_MAX"] == 4615
    assert derived["SHRINCS_SL_SIGNATURE_SIZE"] == 5777
    assert derived["SHRINCS_PUBLIC_KEY_SIZE"] == 48
    assert derived["SHRINCS_SECRET_KEY_SIZE"] == 82
    assert slh_128s["public_key_bytes"] == 32
    assert slh_128s["signature_bytes"] == 7856

    result: Dict[str, object] = {
        "pinned_commit": PINNED_COMMIT,
        "shrincs_derived_constants": derived,
        "slh_dsa_sha2_128s_derived": slh_128s,
        "solana_max_stateful_depth": {
            "packet_1232_pk_plus_sig_only": max_stateful_depth_for_limit(SOLANA_LEGACY_PACKET_BYTES, True, False),
            "v1_4096_pk_plus_sig_only": max_stateful_depth_for_limit(SOLANA_V1_TX_BYTES, True, False),
            "packet_1232_minimal_legacy_tx": max_stateful_depth_for_limit(SOLANA_LEGACY_PACKET_BYTES, True, True),
        },
        "negative_controls": controls,
    }

    if args.vectors and args.vectors.exists():
        vec = check_repo_vectors(args.vectors)
        assert vec["slh-dsa-sha2-128s"]["public_key_bytes"] == slh_128s["public_key_bytes"]
        assert vec["slh-dsa-sha2-128s"]["signature_bytes"] == slh_128s["signature_bytes"]
        assert vec["ml-dsa-44"]["public_key_bytes"] == 1312
        assert vec["ml-dsa-44"]["signature_bytes"] == 2420
        result["repo_vectors_measured"] = vec

    if args.bip363 is not None:
        result["bip363_source_check"] = check_bip363_file(args.bip363, derived)

    if args.state_md is not None:
        actual = sha256_file(args.state_md)
        if actual != PINNED_STATE_MD_SHA256:
            raise ValueError(f"state.md SHA-256 mismatch: got {actual}, expected {PINNED_STATE_MD_SHA256}")
        result["state_md_sha256_verified"] = actual

    if args.json:
        print(json.dumps(result, indent=2, sort_keys=True))
    else:
        print("SHRINCS PQ-02 independent evidence check: OK")
        print(f"  Pinned commit: {PINNED_COMMIT}")
        print(f"  SHRINCS sizes: pk={derived['SHRINCS_PUBLIC_KEY_SIZE']} B, "
              f"sk={derived['SHRINCS_SECRET_KEY_SIZE']} B (seed={derived['SHRINCS_SEED_SIZE']} B + 2 B sf_structure), "
              f"sf_sig={derived['SHRINCS_SF_SIGNATURE_SIZE_MIN']}..{derived['SHRINCS_SF_SIGNATURE_SIZE_MAX']} B, "
              f"sl_sig={derived['SHRINCS_SL_SIGNATURE_SIZE']} B")
        print(f"  SLH-DSA-SHA2-128s (FIPS 205): pk={slh_128s['public_key_bytes']} B, "
              f"sk={slh_128s['secret_key_bytes']} B, sig={slh_128s['signature_bytes']} B")
        print(f"  Solana max stateful depth: packet(pk+sig)=40, v1(pk+sig)=219, minimal_legacy_tx=29")
        print(f"  Negative controls passed: {len(controls)}/{len(controls)}")
        if "bip363_source_check" in result:
            chk = result["bip363_source_check"]
            print(f"  bip-0363.md verified: sha256={chk['sha256']} ({chk['matched_spec_constants']} spec constants matched)")
        if "state_md_sha256_verified" in result:
            print(f"  state.md verified: sha256={result['state_md_sha256_verified']}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
