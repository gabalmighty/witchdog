#!/usr/bin/env python3
"""Signed Witch Dog intelligence bundle: pure-standard-library Ed25519.

The bundle manifest is data only. Verification proves that a snapshot was
produced by the holder of the pinned signing key. It never authorizes code
execution. The signing seed is read from an environment variable in CI and
is never printed. Endpoints pin only the public key below.
"""
from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import os
import re
import sys
from pathlib import Path

# Pinned production public key. Replaced only by a reviewed pull request
# that also rotates the CI signing secret.
PINNED_PUBLIC_KEY_HEX = "678bc2095ee65f04169855bc75c3e2c4ee0d243b68ed8e70cf97d7802d01855b"

BUNDLE_FILES = (
    "data/intel/latest.json",
    "data/intel/npm-advisories.json",
    "data/intel/campaigns/developer-supply-chain-2026.json",
)
OPTIONAL_BUNDLE_FILES = ("data/intel/epss.json",)
FILE_LIMITS = {
    "data/intel/latest.json": 8_000_000,
    "data/intel/epss.json": 4_000_000,
    "data/intel/npm-advisories.json": 2_000_000,
    "data/intel/campaigns/developer-supply-chain-2026.json": 20_000,
    "data/intel/bundle-manifest.json": 65_536,
    "data/intel/bundle-manifest.sig": 512,
}
MANIFEST_NAME = "bundle-manifest.json"
SIGNATURE_NAME = "bundle-manifest.sig"
MANIFEST_KEYS = {"schema_version", "bundle", "issued_utc", "files", "counts"}
COUNT_KEYS = {"advisories", "kev", "zero_wire", "epss_scores", "npm_ranges"}
_HEX64 = re.compile(r"[0-9a-f]{64}")
_HEX128 = re.compile(r"[0-9a-f]{128}")

# --- Ed25519 (RFC 8032), standard library only ---------------------------
_Q = 2**255 - 19
_L = 2**252 + 27742317777372353535851937790883648493


def _inv(value):
    return pow(value % _Q, _Q - 2, _Q)


_D = (-121665 * _inv(121666)) % _Q
_I = pow(2, (_Q - 1) // 4, _Q)


def _xrecover(y):
    value = (y * y - 1) * _inv(_D * y * y + 1) % _Q
    x = pow(value, (_Q + 3) // 8, _Q)
    if (x * x - value) % _Q != 0:
        x = (x * _I) % _Q
    if (x * x - value) % _Q != 0:
        raise ValueError("Point is not on the curve")
    if x % 2 != 0:
        x = _Q - x
    return x


_BY = (4 * _inv(5)) % _Q
_BX = _xrecover(_BY)
_B = (_BX, _BY)


def _edwards(point_p, point_q):
    x1, y1 = point_p
    x2, y2 = point_q
    denom = _D * x1 * x2 * y1 * y2 % _Q
    x3 = (x1 * y2 + x2 * y1) * _inv(1 + denom) % _Q
    y3 = (y1 * y2 + x1 * x2) * _inv(1 - denom) % _Q
    return x3, y3


def _scalarmult(point, scalar):
    if scalar == 0:
        return (0, 1)
    result = _scalarmult(point, scalar >> 1)
    result = _edwards(result, result)
    if scalar & 1:
        result = _edwards(result, point)
    return result


def _encode_point(point):
    x, y = point
    bits = [(y >> i) & 1 for i in range(255)] + [x & 1]
    return bytes(sum(bits[i * 8 + j] << j for j in range(8)) for i in range(32))


def _decode_point(data):
    if len(data) != 32:
        raise ValueError("Encoded point must be 32 bytes")
    y = int.from_bytes(data, "little") & ((1 << 255) - 1)
    sign = data[31] >> 7
    if y >= _Q:
        raise ValueError("Non-canonical point encoding")
    x = _xrecover(y)
    if (x & 1) != sign:
        x = _Q - x
    point = (x, y)
    if _encode_point(point) != data:
        raise ValueError("Non-canonical point encoding")
    return point


def _expand_seed(seed):
    digest = hashlib.sha512(seed).digest()
    scalar = bytearray(digest[:32])
    scalar[0] &= 248
    scalar[31] &= 63
    scalar[31] |= 64
    return int.from_bytes(scalar, "little"), digest[32:]


def pubkey_from_seed(seed):
    if not isinstance(seed, (bytes, bytearray)) or len(seed) != 32:
        raise ValueError("Ed25519 seed must be 32 bytes")
    scalar, _ = _expand_seed(bytes(seed))
    return _encode_point(_scalarmult(_B, scalar))


def generate_keypair(seed=None):
    """Return (seed_hex, public_key_hex). Local key generation helper."""
    if seed is None:
        seed = os.urandom(32)
    return bytes(seed).hex(), pubkey_from_seed(seed).hex()


def sign_bytes(seed, message):
    if not isinstance(seed, (bytes, bytearray)) or len(seed) != 32:
        raise ValueError("Ed25519 seed must be 32 bytes")
    scalar, prefix = _expand_seed(bytes(seed))
    public = _encode_point(_scalarmult(_B, scalar))
    nonce = int.from_bytes(hashlib.sha512(prefix + message).digest(), "little") % _L
    encoded_r = _encode_point(_scalarmult(_B, nonce))
    challenge = int.from_bytes(
        hashlib.sha512(encoded_r + public + message).digest(), "little") % _L
    value = (nonce + challenge * scalar) % _L
    return encoded_r + value.to_bytes(32, "little")


def verify_bytes(public, message, signature):
    if len(public) != 32 or len(signature) != 64:
        return False
    try:
        point_a = _decode_point(public)
        point_r = _decode_point(signature[:32])
    except ValueError:
        return False
    # Reject small-order encodings (for example all-zero key/signature).
    if _scalarmult(point_a, _L) != (0, 1) or _scalarmult(point_r, _L) != (0, 1):
        return False
    value = int.from_bytes(signature[32:], "little")
    if value >= _L:
        return False
    challenge = int.from_bytes(
        hashlib.sha512(signature[:32] + public + message).digest(), "little") % _L
    return _scalarmult(_B, value) == _edwards(point_r, _scalarmult(point_a, challenge))


# --- Bundle manifest -------------------------------------------------------

def canonical_bytes(manifest):
    return json.dumps(manifest, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=True).encode("utf-8")


def _strict_loads(raw):
    def unique(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError("Duplicate JSON key")
            result[key] = value
        return result

    def reject(_value):
        raise ValueError("Invalid JSON constant")

    return json.loads(raw.decode("utf-8"), object_pairs_hook=unique,
                      parse_constant=reject)


def validate_manifest(manifest):
    if not isinstance(manifest, dict) or set(manifest) != MANIFEST_KEYS:
        raise ValueError("Invalid bundle manifest schema")
    if manifest["schema_version"] != 1 or type(manifest["schema_version"]) is not int:
        raise ValueError("Unsupported bundle manifest schema")
    if manifest["bundle"] != "witchdog-intel":
        raise ValueError("Unknown bundle")
    issued = manifest["issued_utc"]
    if not isinstance(issued, str) or not re.fullmatch(
            r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\+00:00", issued):
        raise ValueError("Invalid bundle issue time")
    dt.datetime.fromisoformat(issued)
    files = manifest["files"]
    if not isinstance(files, dict) or not BUNDLE_FILES[:1] or \
            not set(BUNDLE_FILES) <= set(files) <= set(BUNDLE_FILES + OPTIONAL_BUNDLE_FILES):
        raise ValueError("Bundle must cover the required intel files only")
    for path, entry in files.items():
        if not isinstance(entry, dict) or set(entry) != {"sha256", "size"}:
            raise ValueError("Invalid bundle file entry")
        if not isinstance(entry["sha256"], str) or not _HEX64.fullmatch(entry["sha256"]):
            raise ValueError("Invalid bundle file digest")
        if type(entry["size"]) is not int or not 0 < entry["size"] <= FILE_LIMITS[path]:
            raise ValueError("Invalid bundle file size")
    counts = manifest["counts"]
    if not isinstance(counts, dict) or set(counts) != COUNT_KEYS:
        raise ValueError("Invalid bundle counts")
    for value in counts.values():
        if type(value) is not int or not 0 <= value <= 10_000_000:
            raise ValueError("Invalid bundle count")
    # EPSS may be present with zero scores when enrichment was unavailable
    # for a cycle. Positive scores require the EPSS file in the bundle.
    if counts["epss_scores"] > 0 and "data/intel/epss.json" not in files:
        raise ValueError("EPSS count does not match bundle files")
    return manifest


def _normalize(raw):
    # Git on some platforms converts LF to CRLF in working trees.
    # Line endings are not snapshot content. Digest the LF form so a
    # bundle signed on any platform verifies everywhere.
    return raw.replace(b"\r\n", b"\n")


def build_manifest(files, issued_utc, counts):
    entries = {}
    for path, raw in files.items():
        if path not in BUNDLE_FILES + OPTIONAL_BUNDLE_FILES:
            raise ValueError("Unknown bundle file")
        raw = _normalize(raw)
        if not 0 < len(raw) <= FILE_LIMITS[path]:
            raise ValueError("Bundle file exceeds size limit")
        entries[path] = {"sha256": hashlib.sha256(raw).hexdigest(), "size": len(raw)}
    manifest = {"schema_version": 1, "bundle": "witchdog-intel",
                "issued_utc": issued_utc, "files": entries, "counts": dict(counts)}
    return validate_manifest(manifest)


def sign_manifest(seed, manifest):
    validate_manifest(manifest)
    return sign_bytes(seed, canonical_bytes(manifest)).hex()


def verify_manifest(public_hex, manifest, signature_hex):
    if not isinstance(public_hex, str) or not _HEX64.fullmatch(public_hex):
        return False
    if not isinstance(signature_hex, str) or not _HEX128.fullmatch(signature_hex.strip()):
        return False
    try:
        validate_manifest(manifest)
    except (ValueError, TypeError):
        return False
    return verify_bytes(bytes.fromhex(public_hex), canonical_bytes(manifest),
                        bytes.fromhex(signature_hex.strip()))


def check_files(manifest, files):
    """True when every manifest entry matches the supplied raw bytes."""
    validate_manifest(manifest)
    if set(files) != set(manifest["files"]):
        return False
    for path, entry in manifest["files"].items():
        raw = _normalize(files[path])
        if len(raw) != entry["size"] or hashlib.sha256(raw).hexdigest() != entry["sha256"]:
            return False
    return True


def _read_bounded(path, limit):
    if path.is_symlink() or not path.is_file():
        raise ValueError("Bundle file is missing or linked")
    raw = path.read_bytes()
    if len(raw) > limit:
        raise ValueError("Bundle file exceeds size limit")
    return raw


def collect_bundle(directory, issued_utc=None):
    """Read and validate a repo-layout intel directory; return (manifest, files)."""
    sibling = str(Path(__file__).resolve().parent)
    if sibling not in sys.path:
        sys.path.insert(0, sibling)
    directory = Path(directory)
    files = {}
    for path in BUNDLE_FILES:
        # Directory is a data/intel folder: campaign lives in campaigns/.
        local = directory / Path(path).relative_to("data/intel")
        files[path] = _read_bounded(local, FILE_LIMITS[path])
    if (directory / "epss.json").is_file():
        files["data/intel/epss.json"] = _read_bounded(
            directory / "epss.json", FILE_LIMITS["data/intel/epss.json"])
    from validate_intel import validate_document as validate_latest
    rows = validate_latest(_strict_loads(files["data/intel/latest.json"]), complete=True)
    counts = {
        "advisories": len(rows),
        "kev": sum(1 for row in rows if row["source"] == "cisa-kev"),
        "zero_wire": sum(1 for row in rows if row["source"] == "cloudflare-zero-wire"),
        "epss_scores": 0,
        "npm_ranges": 0,
    }
    if "data/intel/epss.json" in files:
        from epss_sync import validate_document as validate_epss
        counts["epss_scores"] = len(validate_epss(
            _strict_loads(files["data/intel/epss.json"])))
    from npm_advisories import validate as validate_npm
    _, _, npm_rows = validate_npm(_strict_loads(files["data/intel/npm-advisories.json"]))
    counts["npm_ranges"] = sum(1 for row in npm_rows if row["withdrawn"] is None)
    from validate_campaign import validate as validate_campaign
    validate_campaign(directory / "campaigns" / "developer-supply-chain-2026.json")
    if issued_utc is None:
        issued_utc = dt.datetime.now(dt.timezone.utc).replace(
            microsecond=0).isoformat()
    return build_manifest(files, issued_utc, counts), files


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    sign = commands.add_parser("sign", help="Sign a collected intel bundle directory")
    sign.add_argument("--dir", type=Path, required=True, help="data/intel directory")
    sign.add_argument("--seed-env", default="INTEL_SIGNING_PRIVATE_KEY")
    sign.add_argument("--issued-utc")
    verify = commands.add_parser("verify", help="Verify a bundle directory")
    verify.add_argument("--dir", type=Path, required=True)
    verify.add_argument("--pubkey-hex", default=PINNED_PUBLIC_KEY_HEX)
    args = parser.parse_args(argv)
    try:
        if args.command == "sign":
            manifest, _ = collect_bundle(
                args.dir, issued_utc=getattr(args, "issued_utc", None))
            seed_hex = os.environ.get(args.seed_env, "")
            if not re.fullmatch(r"[0-9a-f]{64}", seed_hex or ""):
                print("Witch Dog bundle HOLD: signing key is missing or invalid",
                      file=sys.stderr)
                return 2
            signature = sign_manifest(bytes.fromhex(seed_hex), manifest)
            (args.dir / MANIFEST_NAME).write_bytes(
                (json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode("utf-8"))
            (args.dir / SIGNATURE_NAME).write_bytes((signature + "\n").encode("ascii"))
            print(f"Signed intel bundle: {manifest['counts']['advisories']} advisories, "
                  f"issued {manifest['issued_utc']}")
        else:
            raw_manifest = _read_bounded(args.dir / MANIFEST_NAME,
                                         FILE_LIMITS["data/intel/bundle-manifest.json"])
            raw_sig = _read_bounded(args.dir / SIGNATURE_NAME,
                                    FILE_LIMITS["data/intel/bundle-manifest.sig"])
            parsed = validate_manifest(_strict_loads(raw_manifest))
            manifest, _ = collect_bundle(args.dir, issued_utc=parsed["issued_utc"])
            if parsed != manifest or not verify_manifest(
                    args.pubkey_hex, parsed, raw_sig.decode("ascii")):
                print("Witch Dog bundle HOLD: signature or content mismatch",
                      file=sys.stderr)
                return 2
            print("Intel bundle signature verified")
        return 0
    except (OSError, ValueError, TypeError, KeyError, RecursionError):
        print("Witch Dog bundle HOLD: bundle is missing, invalid, or unverifiable",
              file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
