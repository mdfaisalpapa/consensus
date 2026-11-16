"""Physical booth check-in, 1-time kiosk activation PIN, and anonymous thermal slip printing."""

import hashlib
import json
import secrets
from datetime import timedelta
from typing import Any

import frappe
from frappe.utils import get_datetime, now_datetime

from consensus.security.crypto import decrypt_protected_value
from consensus.services.voting import (
    _assert_poll_open,
    _assert_voting_enabled,
    _locked_row,
    _user,
    cast_vote,
)


def _assert_booth_enabled(poll):
    mode = getattr(poll, "polling_mode", "Digital Online Only")
    if mode not in ("Physical Booth Only", "Hybrid (Digital & Physical Booth)"):
        frappe.throw("Physical booth voting is not enabled for this poll.", frappe.ValidationError)
    if not getattr(poll, "allow_booth_voting", False):
        frappe.throw("Physical booth voting is disabled in poll configuration.", frappe.ValidationError)


def _require_booth_officer():
    user = _user()
    if user == "Administrator":
        return
    roles = set(frappe.get_roles(user))
    if not roles.intersection({"Consensus Polling Officer", "Consensus Administrator", "System Manager"}):
        frappe.throw("Only authorized Consensus Polling Officers may access this booth service.", frappe.PermissionError)


def _hash_pin(poll_name: str, eligibility_name: str, pin: str) -> str:
    salt = frappe.local.conf.get("encryption_key") or "consensus_booth_salt"
    raw = f"{poll_name}:{eligibility_name}:{pin}:{salt}".encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def search_booth_electorate(poll_name: str, query: str | None = None) -> list[dict[str, Any]]:
    """Allows Polling Officers to search the frozen roll by query for in-person ID check."""
    _require_booth_officer()
    poll = frappe.get_doc("Consensus Poll", poll_name)
    _assert_booth_enabled(poll)

    filters = {"poll": poll.name}
    rows = frappe.get_all(
        "Consensus Eligibility",
        filters=filters,
        fields=[
            "name", "poll", "voter_user", "voter_category", "context_ref",
            "voting_weight", "status", "booth_authorized", "booth_token_expires_at",
            "encrypted_identity_snapshot", "identity_nonce", "identity_key_version",
            "provider_key", "voter_ref_digest",
        ],
        order_by="context_ref asc, name asc",
        limit=200,
    )

    now = now_datetime()
    results = []
    q = (query or "").strip().lower()

    for r in rows:
        identity_label = r.context_ref or r.voter_user or r.name
        # Decrypt display identity snapshot for officer visual check if present
        try:
            dec = decrypt_protected_value(
                r.encrypted_identity_snapshot, r.identity_nonce,
                "identity_snapshot_encryption", r.identity_key_version,
                poll_name=poll.name, provider_key=r.provider_key,
                voter_ref_digest=r.voter_ref_digest,
            )
            parsed = json.loads(dec.decode("utf-8"))
            fields = parsed.get("fields", [])
            for f in fields:
                if f.get("key") in ("name", "member_name", "flat_no", "unit"):
                    identity_label += f" - {f.get('value')}"
        except Exception:
            pass

        if q and q not in identity_label.lower():
            continue

        is_hold = bool(r.booth_authorized and r.booth_token_expires_at and get_datetime(r.booth_token_expires_at) > now)
        display_status = "Already Voted" if r.status == "Voted" else ("Booth PIN Active" if is_hold else r.status)

        results.append({
            "eligibility_name": r.name,
            "display_label": identity_label,
            "context_ref": r.context_ref or "",
            "voting_weight": float(r.voting_weight),
            "status": display_status,
            "can_issue_pin": r.status == "Eligible",
        })

    return results


def issue_booth_pin(poll_name: str, eligibility_name: str) -> dict[str, Any]:
    """Issues a single-use 6-digit PIN for the organization kiosk after physical ID check."""
    _require_booth_officer()
    poll = frappe.get_doc("Consensus Poll", poll_name)
    _assert_voting_enabled(poll)
    _assert_poll_open(poll)
    _assert_booth_enabled(poll)

    _locked_row("Consensus Poll", poll.name)
    _locked_row("Consensus Eligibility", eligibility_name)

    elig = frappe.get_doc("Consensus Eligibility", eligibility_name)
    if elig.poll != poll.name:
        frappe.throw("Invalid eligibility record for this poll.")
    if elig.status != "Eligible":
        frappe.throw(f"Voter is not eligible to vote (Current status: {elig.status}).")

    ttl = int(getattr(poll, "booth_pin_ttl_minutes", 10) or 10)
    now = now_datetime()
    expires_at = now + timedelta(minutes=ttl)

    # Generate 6-digit numeric PIN
    pin = f"{secrets.randbelow(900_000) + 100_000}"
    pin_hash = _hash_pin(poll.name, elig.name, pin)

    frappe.db.set_value(
        "Consensus Eligibility", elig.name,
        {
            "booth_authorized": 1,
            "booth_token_hash": pin_hash,
            "booth_token_expires_at": expires_at,
            "booth_checked_in_by": _user(),
        },
        update_modified=False,
    )

    return {
        "success": True,
        "eligibility_name": elig.name,
        "pin": pin,
        "expires_in_minutes": ttl,
        "context_ref": elig.context_ref or "",
        "voting_weight": float(elig.voting_weight),
    }


def kiosk_activate_ballot(poll_name: str, pin: str) -> dict[str, Any]:
    """Called on the booth kiosk when voter types the 6-digit PIN. Burns token immediately."""
    poll = frappe.get_doc("Consensus Poll", poll_name)
    _assert_voting_enabled(poll)
    _assert_poll_open(poll)
    _assert_booth_enabled(poll)

    pin = (pin or "").strip()
    if not pin or len(pin) != 6 or not pin.isdigit():
        frappe.throw("Please enter a valid 6-digit booth PIN.", frappe.ValidationError)

    now = now_datetime()
    # Find matching active booth authorization
    rows = frappe.get_all(
        "Consensus Eligibility",
        filters={
            "poll": poll.name,
            "booth_authorized": 1,
            "booth_token_expires_at": [">=", now],
            "status": "Eligible",
        },
        fields=["name", "voting_weight", "voter_user", "booth_token_hash"],
    )

    matched_row = None
    for r in rows:
        expected_hash = _hash_pin(poll.name, r.name, pin)
        if secrets.compare_digest(r.booth_token_hash or "", expected_hash):
            matched_row = r
            break

    if not matched_row:
        frappe.throw("Invalid or expired Booth Activation PIN. Please ask the Polling Officer for assistance.", frappe.ValidationError)

    # SINGLE-USE BURN: Destroy the PIN hash immediately so it cannot be reused
    _locked_row("Consensus Eligibility", matched_row.name)
    transient_kiosk_key = secrets.token_urlsafe(32)
    cache_key = f"consensus:kiosk_session:{poll.name}:{transient_kiosk_key}"

    frappe.cache().set_value(
        cache_key,
        json.dumps({
            "eligibility_name": matched_row.name,
            "voter_user": matched_row.voter_user,
            "voting_weight": float(matched_row.voting_weight),
        }),
        expires_in_sec=600,
    )

    frappe.db.set_value(
        "Consensus Eligibility", matched_row.name,
        {"booth_token_hash": "", "booth_authorized": 0},
        update_modified=False,
    )

    # Fetch options
    options = frappe.get_all(
        "Consensus Poll Option",
        filters={"poll": poll.name, "enabled": 1},
        fields=["option_key", "option_label", "frozen_label", "description"],
        order_by="display_order asc, name asc",
    )

    return {
        "success": True,
        "kiosk_session_token": transient_kiosk_key,
        "ballot_token": transient_kiosk_key,
        "voting_weight": float(matched_row.voting_weight),
        "poll": {
            "name": poll.name,
            "title": poll.frozen_title or poll.title,
            "description": poll.description or "",
            "kiosk_auto_reset_seconds": getattr(poll, "kiosk_auto_reset_seconds", 15) or 15,
            "options": [
                {
                    "name": o.option_key,
                    "option_key": o.option_key,
                    "title": o.frozen_label or o.option_label,
                    "description": o.description or "",
                }
                for o in options
            ],
        },
        "options": [
            {
                "option_key": o.option_key,
                "label": o.frozen_label or o.option_label,
                "description": o.description or "",
            }
            for o in options
        ],
    }


def activate_kiosk_ballot(poll_name: str, pin: str) -> dict[str, Any]:
    """Alias for kiosk_activate_ballot."""
    return kiosk_activate_ballot(poll_name, pin)



def kiosk_cast_vote(poll_name: str, option_key: str, kiosk_session_token: str) -> dict[str, Any]:
    """Casts the ballot anonymously from the booth kiosk and returns thermal slip payload."""
    poll = frappe.get_doc("Consensus Poll", poll_name)
    _assert_voting_enabled(poll)
    _assert_poll_open(poll)
    _assert_booth_enabled(poll)

    cache_key = f"consensus:kiosk_session:{poll.name}:{kiosk_session_token}"
    raw = frappe.cache().get_value(cache_key)
    if not raw:
        frappe.throw("Kiosk voting session has expired. Please see the Polling Officer.", frappe.ValidationError)

    session_data = json.loads(raw)
    eligibility_name = session_data["eligibility_name"]
    voter_user = session_data["voter_user"]

    # Burn kiosk session token
    frappe.cache().delete_value(cache_key)

    # Ephemeral random idempotency key for kiosk cast
    idempotency_key = secrets.token_urlsafe(32)

    # Accept either option_key or option name/ID
    target_option_key = option_key
    opt = frappe.db.get_value("Consensus Poll Option", {"poll": poll.name, "name": option_key}, ["option_key"], as_dict=True)
    if opt and opt.option_key:
        target_option_key = opt.option_key

    # Cast using service account context
    orig_user = getattr(frappe.session, "user", "Administrator")
    try:
        frappe.session.user = voter_user or "Administrator"
        cast_result = cast_vote(
            poll_name=poll.name,
            option_name=target_option_key,
            idempotency_key=idempotency_key,
            eligibility_name=eligibility_name,
            is_booth=True,
        )
    finally:
        frappe.session.user = orig_user

    # Update authorization_method explicitly on Consensus Participation
    elig = frappe.get_doc("Consensus Eligibility", eligibility_name)
    frappe.db.set_value(
        "Consensus Participation",
        {"poll": poll.name, "voter_ref_digest": elig.voter_ref_digest},
        "authorization_method",
        "Physical Booth Kiosk (Officer Verified)",
        update_modified=False,
    )

    # Fetch option details for slip
    opt_label = option_key
    opt_row = frappe.db.get_value("Consensus Poll Option", {"poll": poll.name, "option_key": option_key}, ["option_label", "frozen_label"], as_dict=True)
    if not opt_row:
        opt_row = frappe.db.get_value("Consensus Poll Option", option_key, ["option_label", "frozen_label", "option_key"], as_dict=True)
    if opt_row:
        opt_label = opt_row.frozen_label or opt_row.option_label or option_key

    # Construct Anonymous Thermal Slip Payload (VVPAT Standard: Zero Identity Fields)
    thermal_slip = {
        "poll_title": poll.frozen_title or poll.title,
        "poll_name": poll.name,
        "cast_on": str(cast_result["cast_on"]),
        "selected_option": opt_label,
        "option_title": opt_label,
        "voting_weight": cast_result["voting_weight"],
        "receipt_code": cast_result["receipt_code"],
        "ballot_hash": cast_result["ballot_hash"],
        "verification_url": f"/consensus-register?poll={poll.name}&receipt={cast_result['receipt_code']}",
    }

    return {
        "success": True,
        "poll": poll.name,
        "poll_title": poll.frozen_title or poll.title,
        "option_title": opt_label,
        "cast_at": str(cast_result["cast_on"]),
        "receipt_code": cast_result["receipt_code"],
        "ballot_hash": cast_result["ballot_hash"],
        "enable_thermal_receipt": bool(getattr(poll, "enable_thermal_receipt", False)),
        "thermal_slip": thermal_slip,
        "kiosk_auto_reset_seconds": getattr(poll, "kiosk_auto_reset_seconds", 15) or 15,
    }
