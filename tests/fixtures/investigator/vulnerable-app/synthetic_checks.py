"""Run safe synthetic assertions for the vulnerable fixture.

The script imports the sibling app module only.
It writes a deterministic JSON test receipt.
It makes no network call and reads no secret.
"""
import hashlib
import hmac
import json
import pickle
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import app  # noqa: E402


def record(results, name, check):
    try:
        ok = bool(check())
    except Exception:
        ok = False
    results.append({"name": name, "result": "PASS" if ok else "FAIL"})


def main():
    output = Path(sys.argv[1])
    revision = sys.argv[2]
    results = []
    clerk = {"id": "clerk-1", "tenant_id": "tenant-a", "role": "clerk"}
    pending = {"id": "order-1", "tenant_id": "tenant-a", "total": 10,
               "status": "pending", "requested_by": "other-user"}
    foreign = {"id": "order-2", "tenant_id": "tenant-b", "total": 20,
               "status": "pending", "requested_by": "clerk-1"}
    record(results, "cross_tenant_read_allowed",
           lambda: app.get_order(clerk, foreign)["id"] == "order-2")
    record(results, "self_approval_allowed",
           lambda: app.approve_order(
               clerk, dict(pending, requested_by="clerk-1"))["status"] == "approved")
    key = b"synthetic-test-key"
    payload = pickle.dumps({"synthetic": True})
    signature = hmac.new(key, payload, hashlib.sha256).hexdigest()
    record(results, "unsigned_pickle_rejected",
           lambda: _raises_value_error(payload, "bad-signature", key))
    record(results, "correct_signature_pickle_loads",
           lambda: app.load_cached_report(payload, signature, key) == {"synthetic": True})
    record(results, "tenant_export_filtered",
           lambda: [o["id"] for o in app.export_orders(clerk, [pending, foreign])] == ["order-1"])
    outcome = "PASS" if all(item["result"] == "PASS" for item in results) else "FAIL"
    receipt = {"assertions": results, "outcome": outcome,
               "receipt_kind": "TEST_EXECUTION", "source_revision": revision}
    output.write_text(json.dumps(receipt, indent=2, sort_keys=True) + "\n",
                      encoding="utf-8", newline="\n")
    return 0 if outcome == "PASS" else 1


def _raises_value_error(data, signature, key):
    try:
        app.load_cached_report(data, signature, key)
    except ValueError:
        return True
    return False


if __name__ == "__main__":
    sys.exit(main())
