"""Run safe synthetic assertions for the clean fixture.

The script imports the sibling app module only.
It writes a deterministic JSON test receipt.
It makes no network call and reads no secret.
"""
import json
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


def raises(error, call):
    try:
        call()
    except error:
        return True
    return False


def main():
    output = Path(sys.argv[1])
    revision = sys.argv[2]
    results = []
    clerk = {"id": "clerk-1", "tenant_id": "tenant-a", "role": "clerk"}
    manager = {"id": "manager-1", "tenant_id": "tenant-a", "role": "manager"}
    pending = {"id": "order-1", "tenant_id": "tenant-a", "total": 10,
               "status": "pending", "requested_by": "clerk-1"}
    foreign = {"id": "order-2", "tenant_id": "tenant-b", "total": 20,
               "status": "pending", "requested_by": "clerk-1"}
    record(results, "cross_tenant_read_rejected",
           lambda: raises(PermissionError, lambda: app.get_order(clerk, foreign)))
    record(results, "own_tenant_read_allowed",
           lambda: app.get_order(clerk, pending)["id"] == "order-1")
    record(results, "self_approval_rejected",
           lambda: raises(PermissionError, lambda: app.approve_order(
               dict(manager, id="clerk-1"), dict(pending))))
    record(results, "clerk_approval_rejected",
           lambda: raises(PermissionError, lambda: app.approve_order(
               clerk, dict(pending, requested_by="other-user"))))
    record(results, "manager_approval_allowed",
           lambda: app.approve_order(manager, dict(pending))["status"] == "approved")
    record(results, "tenant_export_filtered",
           lambda: [o["id"] for o in app.export_orders(clerk, [pending, foreign])] == ["order-1"])
    record(results, "no_cached_report_loader",
           lambda: not hasattr(app, "load_cached_report"))
    outcome = "PASS" if all(item["result"] == "PASS" for item in results) else "FAIL"
    receipt = {"assertions": results, "outcome": outcome,
               "receipt_kind": "TEST_EXECUTION", "source_revision": revision}
    output.write_text(json.dumps(receipt, indent=2, sort_keys=True) + "\n",
                      encoding="utf-8", newline="\n")
    return 0 if outcome == "PASS" else 1


if __name__ == "__main__":
    sys.exit(main())
