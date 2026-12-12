"""Synthetic clean fixture for WDG-INV-01. No real secrets. No network.

Controls:
1. get_order checks tenant ownership on the server.
2. approve_order blocks self-approval.
3. export_orders filters by the actor tenant.
No unsafe loader is present.
"""
import hashlib
import hmac


def verify_signature(data, signature, key):
    expected = hmac.new(key, data, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, signature)


def get_order(actor, order):
    if order["tenant_id"] != actor["tenant_id"]:
        raise PermissionError("cross-tenant order")
    return {"id": order["id"], "tenant": order["tenant_id"], "total": order["total"]}


def approve_order(actor, order):
    if actor["role"] != "manager":
        raise PermissionError("manager role required")
    if order["requested_by"] == actor["id"]:
        raise PermissionError("self-approval is not allowed")
    if order["status"] != "pending":
        raise ValueError("not pending")
    order["status"] = "approved"
    order["approved_by"] = actor["id"]
    return order


def export_orders(actor, orders):
    return [o for o in orders if o["tenant_id"] == actor["tenant_id"]]
