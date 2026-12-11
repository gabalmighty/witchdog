"""Synthetic vulnerable fixture for WDG-INV-01. No real secrets. No network.

Known defects for the investigator (not flagged by deterministic rules):
1. get_order returns any tenant order. It never checks the actor tenant.
2. approve_order lets a clerk approve the clerk's own order.
Known scanner candidate:
3. load_cached_report uses pickle, but only after a signature check.
Clean control:
4. export_orders filters by the actor tenant before export.
"""
import hashlib
import hmac
import pickle


def verify_signature(data, signature, key):
    expected = hmac.new(key, data, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, signature)


def load_cached_report(data, signature, key):
    # Mitigating control: reject unsigned data before the pickle sink.
    if not verify_signature(data, signature, key):
        raise ValueError("bad signature")
    return pickle.loads(data)


def get_order(actor, order):
    # DEFECT: no tenant or ownership check on the actor.
    return {"id": order["id"], "tenant": order["tenant_id"], "total": order["total"]}


def approve_order(actor, order):
    # DEFECT: the requester can approve the same order.
    if order["status"] != "pending":
        raise ValueError("not pending")
    order["status"] = "approved"
    order["approved_by"] = actor["id"]
    return order


def export_orders(actor, orders):
    # Clean control: server-side tenant filter.
    return [o for o in orders if o["tenant_id"] == actor["tenant_id"]]
