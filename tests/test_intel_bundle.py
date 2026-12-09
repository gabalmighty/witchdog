"""Ed25519 and intel bundle manifest tests (RFC 8032 vectors)."""
import hashlib
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import intel_bundle as bundle

sys.path.pop(0)

# RFC 8032 section 7.1 TEST 1 (empty message).
RFC_SEED = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"
RFC_PUBLIC = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
RFC_SIGNATURE = (
    "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
    "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b")


class Ed25519Tests(unittest.TestCase):
    def test_rfc8032_vector(self):
        seed = bytes.fromhex(RFC_SEED)
        self.assertEqual(bundle.pubkey_from_seed(seed).hex(), RFC_PUBLIC)
        signature = bundle.sign_bytes(seed, b"")
        self.assertEqual(signature.hex(), RFC_SIGNATURE)
        self.assertTrue(bundle.verify_bytes(bytes.fromhex(RFC_PUBLIC), b"", signature))

    def test_roundtrip_and_tamper(self):
        seed_hex, public_hex = bundle.generate_keypair(b"\x07" * 32)
        signature = bundle.sign_bytes(bytes.fromhex(seed_hex), b"bundle-bytes")
        self.assertTrue(bundle.verify_bytes(
            bytes.fromhex(public_hex), b"bundle-bytes", signature))
        self.assertFalse(bundle.verify_bytes(
            bytes.fromhex(public_hex), b"other-bytes", signature))
        tampered = bytearray(signature)
        tampered[40] ^= 1
        self.assertFalse(bundle.verify_bytes(
            bytes.fromhex(public_hex), b"bundle-bytes", bytes(tampered)))

    def test_malformed_keys_rejected(self):
        with self.assertRaises(ValueError):
            bundle.pubkey_from_seed(b"short")
        self.assertFalse(bundle.verify_bytes(b"\x00" * 32, b"x", b"\x00" * 64))
        self.assertFalse(bundle.verify_bytes(b"\x00" * 32, b"x", b"short"))


def sample_files():
    return {
        "data/intel/latest.json": b"{}\n",
        "data/intel/npm-advisories.json": b"{}\n",
        "data/intel/campaigns/developer-supply-chain-2026.json": b"{}\n",
    }


def sample_counts():
    return {"advisories": 3, "kev": 2, "zero_wire": 1,
            "epss_scores": 0, "npm_ranges": 4}


class ManifestTests(unittest.TestCase):
    def test_build_sign_verify_and_check_files(self):
        files = sample_files()
        manifest = bundle.build_manifest(
            files, "2026-12-10T00:00:00+00:00", sample_counts())
        self.assertEqual(manifest["files"]["data/intel/latest.json"]["sha256"],
                         hashlib.sha256(b"{}\n").hexdigest())
        seed_hex, public_hex = bundle.generate_keypair(b"\x09" * 32)
        signature = bundle.sign_manifest(bytes.fromhex(seed_hex), manifest)
        self.assertTrue(bundle.verify_manifest(public_hex, manifest, signature))
        self.assertTrue(bundle.check_files(manifest, files))
        changed = dict(files)
        changed["data/intel/latest.json"] = b"changed\n"
        self.assertFalse(bundle.check_files(manifest, changed))
        forged = dict(manifest)
        forged["counts"] = dict(manifest["counts"], kev=99)
        self.assertFalse(bundle.verify_manifest(public_hex, forged, signature))

    def test_required_files_and_counts_enforced(self):
        with self.assertRaises(ValueError):
            bundle.build_manifest({"data/intel/latest.json": b"{}\n"},
                                  "2026-12-10T00:00:00+00:00", sample_counts())
        files = sample_files()
        files["data/intel/epss.json"] = b"{}\n"
        counts = dict(sample_counts(), epss_scores=0)
        # A present EPSS file with zero scores is valid (enrichment was
        # unavailable for the cycle). The file set stays stable for the
        # proposal step, which must never reference a missing path.
        manifest = bundle.build_manifest(
            files, "2026-12-10T00:00:00+00:00", counts)
        self.assertIn("data/intel/epss.json", manifest["files"])
        with self.assertRaises(ValueError):
            bundle.build_manifest(sample_files(), "2026-12-10T00:00:00+00:00",
                                  dict(sample_counts(), epss_scores=5))

    def test_crlf_working_tree_bytes_still_verify(self):
        # Git autocrlf on some platforms converts bundle files to CRLF.
        # Digests cover the LF form, so verification must still pass.
        files = sample_files()
        manifest = bundle.build_manifest(
            files, "2026-12-10T00:00:00+00:00", sample_counts())
        crlf_files = {path: raw.replace(b"\n", b"\r\n")
                      for path, raw in files.items()}
        self.assertTrue(bundle.check_files(manifest, crlf_files))
        crlf_manifest = bundle.build_manifest(
            crlf_files, "2026-12-10T00:00:00+00:00", sample_counts())
        self.assertEqual(crlf_manifest["files"], manifest["files"])

    def test_unknown_file_rejected(self):
        files = sample_files()
        files["data/intel/evil.json"] = b"{}\n"
        with self.assertRaises(ValueError):
            bundle.build_manifest(files, "2026-12-10T00:00:00+00:00", sample_counts())

    def test_pinned_key_shape(self):
        self.assertEqual(len(bundle.PINNED_PUBLIC_KEY_HEX), 64)
        int(bundle.PINNED_PUBLIC_KEY_HEX, 16)


if __name__ == "__main__":
    unittest.main()
