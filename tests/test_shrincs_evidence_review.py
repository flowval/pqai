"""Tests for independent SHRINCS (PQ-02) evidence verification."""
from __future__ import annotations

import importlib.util
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT_PATH = ROOT / "scripts" / "verify_shrincs_evidence.py"

spec = importlib.util.spec_from_file_location("verify_shrincs_evidence", SCRIPT_PATH)
assert spec is not None and spec.loader is not None
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)


class ShrincsEvidenceReviewTests(unittest.TestCase):
    def test_shrincs_derived_constants_match_bip363(self) -> None:
        c = mod.derive_shrincs_constants()
        self.assertEqual(c["SHRINCS_PUBLIC_KEY_SIZE"], 48)
        self.assertEqual(c["SHRINCS_SEED_SIZE"], 48)
        self.assertEqual(c["SHRINCS_SF_STRUCTURE_SIZE"], 2)
        self.assertEqual(c["SHRINCS_SECRET_KEY_SIZE"], 82)
        self.assertEqual(c["WOTS_C_CHAINS_SIZE"], 512)
        self.assertEqual(c["WOTS_C_CONSTANT_SUM"], 240)
        self.assertEqual(c["FXMSS_SIGNATURE_SIZE_MIN"], 530)
        self.assertEqual(c["FXMSS_SIGNATURE_SIZE_MAX"], 4594)
        self.assertEqual(c["SHRINCS_SF_SIGNATURE_SIZE_MIN"], 548)
        self.assertEqual(c["SHRINCS_SF_SIGNATURE_SIZE_MAX"], 4615)
        self.assertEqual(c["WOTS_TW_CHAIN_COUNT1"], 32)
        self.assertEqual(c["WOTS_TW_CHECKSUM_MAX"], 480)
        self.assertEqual(c["WOTS_TW_CHAIN_COUNT2"], 3)
        self.assertEqual(c["WOTS_TW_CHAIN_COUNT"], 35)
        self.assertEqual(c["WOTS_TW_CHAINS_SIZE"], 560)
        self.assertEqual(c["SPHX_XMSS_SIGNATURE_SIZE"], 704)
        self.assertEqual(c["HYPERTREE_SIGNATURE_SIZE"], 3520)
        self.assertEqual(c["FORS_DIGEST_SIZE"], 17)
        self.assertEqual(c["FORS_SIGNATURE_SIZE"], 2240)
        self.assertEqual(c["SPHX_SIGNATURE_SIZE"], 5776)
        self.assertEqual(c["SHRINCS_SL_SIGNATURE_SIZE"], 5777)
        self.assertEqual(c["SPHX_TREE_INDEX_BITS"], 36)
        self.assertEqual(c["SPHX_DIGEST_TREE_INDEX_SIZE"], 5)
        self.assertEqual(c["SPHX_DIGEST_LEAF_INDEX_SIZE"], 2)
        self.assertEqual(c["SPHX_TOTAL_HEIGHT"], 45)
        self.assertEqual(c["SPHX_DIGEST_PREFIX_SIZE"], 24)

    def test_stateful_depth_step_widths(self) -> None:
        # Leaf index width steps at depths 8->9, 16->17, 24->25
        self.assertEqual(mod.shrincs_stateful_sig_size(1), 548)
        self.assertEqual(mod.shrincs_stateful_sig_size(8), 548 + 7 * 16)
        self.assertEqual(mod.shrincs_stateful_sig_size(9), 548 + 8 * 16 + 1)
        self.assertEqual(mod.shrincs_stateful_sig_size(16), 548 + 15 * 16 + 1)
        self.assertEqual(mod.shrincs_stateful_sig_size(17), 548 + 16 * 16 + 2)
        self.assertEqual(mod.shrincs_stateful_sig_size(24), 548 + 23 * 16 + 2)
        self.assertEqual(mod.shrincs_stateful_sig_size(25), 548 + 24 * 16 + 3)
        self.assertEqual(mod.shrincs_stateful_sig_size(255), 4615)

    def test_fips205_slh_dsa_sha2_128s_matches_standard(self) -> None:
        s = mod.derive_fips205_slh_dsa_sha2_128s()
        self.assertEqual(s["public_key_bytes"], 32)
        self.assertEqual(s["secret_key_bytes"], 64)
        self.assertEqual(s["signature_bytes"], 7856)

    def test_solana_boundaries(self) -> None:
        self.assertEqual(mod.max_stateful_depth_for_limit(1232, True, False), 40)
        self.assertEqual(mod.max_stateful_depth_for_limit(4096, True, False), 219)
        self.assertEqual(mod.max_stateful_depth_for_limit(1232, True, True), 29)

    def test_negative_controls_all_pass(self) -> None:
        c = mod.derive_shrincs_constants()
        controls = mod.run_negative_controls(c)
        self.assertGreaterEqual(len(controls), 7)
        self.assertTrue(all(item["passed"] for item in controls))

    def test_negative_control_tampered_bip_hash_rejected(self) -> None:
        c = mod.derive_shrincs_constants()
        with tempfile.TemporaryDirectory() as tmp:
            fake = Path(tmp) / "bip-0363.md"
            fake.write_text("tampered content", encoding="utf-8")
            with self.assertRaises(ValueError):
                mod.check_bip363_file(fake, c)

    def test_repo_vectors_match_expected_sizes(self) -> None:
        vec = mod.check_repo_vectors(ROOT / "vectors" / "pq-signatures-v1.json")
        self.assertEqual(vec["slh-dsa-sha2-128s"], {"public_key_bytes": 32, "signature_bytes": 7856})
        self.assertEqual(vec["ml-dsa-44"], {"public_key_bytes": 1312, "signature_bytes": 2420})


if __name__ == "__main__":
    unittest.main()
