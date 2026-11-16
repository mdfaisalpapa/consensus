"""Poll lifecycle, OTP authorization, atomic casting and voter-bound recovery."""
from __future__ import annotations

import hashlib
import json
import secrets

import frappe
from frappe.utils import get_datetime, now_datetime

from consensus.security.crypto import decrypt_protected_value, idempotency_digest, otp_digest
from consensus.security.permissions import require_poll_administrator
from consensus.security.secrets import resolve_secret
from consensus.services.hashes import ballot_hash

OTP_TTL = 300
OTP_COOLDOWN = 60
OTP_MAX_ATTEMPTS = 5
OTP_AUTH_TTL = 600


def _user():
    user = frappe.session.user
    if not user or user == "Guest":
        frappe.throw("Authentication is required.", frappe.PermissionError)
    return user


def _otp_cache_key(kind, poll, user, voter_digest):
    raw = "\0".join((kind, poll, user, voter_digest)).encode()
    return "consensus:otp:" + hashlib.sha256(raw).hexdigest()


def _locked_row(doctype: str, name: str):
    """Use Frappe's database abstraction for MariaDB/PostgreSQL row locking."""
    return frappe.db.get_value(doctype, name, "name", for_update=True)


def _assert_poll_open(poll):
    now = get_datetime(now_datetime())
    if poll.status != "Open" or now < get_datetime(poll.starts_at) or now > get_datetime(poll.ends_at):
        frappe.throw("This poll is not currently open for voting.")


def _assert_voting_enabled(poll):
    from consensus.providers.registry import get_registered_provider
    provider = get_registered_provider(poll.snapshot_provider_key)
    if hasattr(provider, "assert_voting_enabled"):
        provider.assert_voting_enabled({"poll_name": poll.name, "poll_type": poll.poll_type})


def _eligible(poll_name, user, eligibility_name=None, lock=False):
    if eligibility_name == poll_name:
        eligibility_name = None
    if eligibility_name:
        filters = {"name": eligibility_name, "poll": poll_name, "voter_user": user, "status": ["in", ["Eligible", "Voted"]]}
        rows = frappe.get_all("Consensus Eligibility", filters=filters, fields=["name"], limit=1)
        if not rows:
            frappe.throw("Your account is not allocated to vote in this poll with the specified eligibility.", frappe.PermissionError)
    else:
        filters = {"poll": poll_name, "voter_user": user, "status": ["in", ["Eligible", "Voted"]]}
        rows = frappe.get_all("Consensus Eligibility", filters=filters, fields=["name"], limit=2)
        if len(rows) > 1:
            frappe.throw("Multiple eligible allocations exist. Please specify the eligibility allocation.", frappe.ValidationError)
        if len(rows) != 1:
            frappe.throw("Your account is not allocated to vote in this poll.", frappe.PermissionError)
    if lock:
        _locked_row("Consensus Eligibility", rows[0].name)
    eligibility = frappe.get_doc("Consensus Eligibility", rows[0].name)
    if lock:
        eligibility.reload()
    return eligibility


def _assert_otp(poll, user, eligibility):
    if not poll.require_otp:
        return
    auth_key = _otp_cache_key("verified", poll.name, user, eligibility.voter_ref_digest)
    if not frappe.cache().get_value(auth_key):
        frappe.throw("Complete OTP verification before voting.", frappe.PermissionError)


def send_voting_otp(poll_name: str, eligibility_name: str | None = None, channel: str | None = None):
    user = _user()
    poll = frappe.get_doc("Consensus Poll", poll_name)
    _assert_voting_enabled(poll)
    _assert_poll_open(poll)
    eligibility = _eligible(poll.name, user, eligibility_name=eligibility_name)
    if eligibility.status != "Eligible":
        frappe.throw("A vote has already been recorded for this voter.")
    if not poll.require_otp:
        return {"success": True, "otp_required": False}
    settings = frappe.get_single("Voting Integration Settings")
    if not settings.otp_enabled:
        frappe.throw("OTP delivery is disabled in Consensus settings.")

    # Determine channel and validate allowance on poll
    chosen_channel = (channel or "email").lower()
    allowed_channels = []
    if getattr(poll, "allow_email_auth", True):
        allowed_channels.append("email")
    if getattr(poll, "allow_telegram_auth", False):
        allowed_channels.append("telegram")
    if getattr(poll, "allow_whatsapp_auth", False):
        allowed_channels.append("whatsapp")
    if getattr(poll, "allow_sms_auth", False):
        allowed_channels.append("sms")

    if not allowed_channels:
        allowed_channels = ["email"]

    if chosen_channel not in allowed_channels:
        frappe.throw(f"Channel '{chosen_channel}' is not allowed for this poll. Allowed: {', '.join(allowed_channels)}")

    provider = __import__("consensus.providers.registry", fromlist=["get_registered_provider"]).get_registered_provider(
        poll.snapshot_provider_key
    )
    voter_ref = decrypt_protected_value(
        eligibility.encrypted_voter_reference, eligibility.reference_nonce,
        "provider_reference_encryption", eligibility.reference_key_version,
        poll_name=poll.name, provider_key=eligibility.provider_key,
        voter_ref_digest=eligibility.voter_ref_digest,
    ).decode("utf-8")
    if provider.api_version != eligibility.provider_api_version:
        frappe.throw("The poll's voter provider API version is unavailable.")

    cache = frappe.cache()
    cooldown = _otp_cache_key("cooldown", poll.name, user, eligibility.voter_ref_digest)
    if cache.get_value(cooldown):
        frappe.throw("Wait before requesting another OTP.")
    sends_key = _otp_cache_key("sends", poll.name, user, eligibility.voter_ref_digest)
    sends = int(cache.get_value(sends_key) or 0)
    if sends >= 5:
        frappe.throw("The OTP send limit was reached. Try again later.")
    cache.set_value(sends_key, sends + 1, expires_in_sec=900)
    code = f"{secrets.randbelow(1_000_000):06d}"
    _, key_version = resolve_secret("otp_hmac")
    digest = otp_digest(poll.name, user, eligibility.voter_ref_digest, code, key_version)
    cache.set_value(_otp_cache_key("pending", poll.name, user, eligibility.voter_ref_digest),
                    json.dumps({"digest": digest, "version": key_version, "attempts": 0}), expires_in_sec=OTP_TTL)
    cache.set_value(cooldown, "1", expires_in_sec=OTP_COOLDOWN)

    # Dispatch via Provider if supported, otherwise fallback for email
    dispatched = False
    if hasattr(provider, "send_voter_message"):
        res = provider.send_voter_message(
            voter_ref=voter_ref,
            channel=chosen_channel,
            message_type="otp",
            payload={
                "code": code,
                "poll_name": poll.name,
                "poll_title": poll.title,
                "expires_in_minutes": 5,
            },
        )
        if isinstance(res, dict) and res.get("success"):
            dispatched = True
        elif isinstance(res, dict) and res.get("error"):
            frappe.throw(f"Failed to dispatch OTP via {chosen_channel}: {res.get('error')}")

    if not dispatched:
        if chosen_channel == "email":
            destination = provider.get_contact_destination(voter_ref, "email")
            email = destination.get("destination") if isinstance(destination, dict) else None
            if not email:
                frappe.throw("The voter provider has no verified email delivery destination.")
            frappe.sendmail(recipients=[email], subject="Your voting verification code",
                            message=f"Your Consensus verification code is {code}. It expires in five minutes.")
        else:
            frappe.throw(f"Provider does not support message dispatch for {chosen_channel}.")

    return {"success": True, "otp_required": True, "channel": chosen_channel}


def verify_voting_otp(poll_name: str, code: str, eligibility_name: str | None = None):
    user = _user()
    poll = frappe.get_doc("Consensus Poll", poll_name)
    _assert_voting_enabled(poll)
    _assert_poll_open(poll)
    eligibility = _eligible(poll.name, user, eligibility_name=eligibility_name)
    key = _otp_cache_key("pending", poll.name, user, eligibility.voter_ref_digest)
    cache = frappe.cache()
    raw = cache.get_value(key)
    if not raw:
        frappe.throw("The OTP has expired or was not requested.")
    pending = json.loads(raw)
    if int(pending.get("attempts", 0)) >= OTP_MAX_ATTEMPTS:
        cache.delete_value(key)
        frappe.throw("Maximum OTP attempts exceeded.")
    actual = otp_digest(poll.name, user, eligibility.voter_ref_digest, str(code), pending["version"])
    if not secrets.compare_digest(actual, pending["digest"]):
        pending["attempts"] = int(pending.get("attempts", 0)) + 1
        cache.set_value(key, json.dumps(pending), expires_in_sec=OTP_TTL)
        frappe.throw("The OTP is invalid.")
    cache.delete_value(key)
    cache.set_value(_otp_cache_key("verified", poll.name, user, eligibility.voter_ref_digest),
                    "1", expires_in_sec=OTP_AUTH_TTL)
    return {"success": True}


def open_poll(poll_name: str):
    require_poll_administrator()
    _locked_row("Consensus Poll", poll_name)
    poll = frappe.get_doc("Consensus Poll", poll_name)
    if poll.status != "Draft" or poll.snapshot_state != "Complete":
        frappe.throw("Only a draft poll with a completed eligibility snapshot can open.")
    from consensus.services.eligibility import verify_eligibility_snapshot
    verify_eligibility_snapshot(poll.name)
    if get_datetime(poll.starts_at) > get_datetime(now_datetime()):
        poll.status = "Scheduled"
    else:
        poll.status = "Open"
    poll.save(ignore_permissions=True)
    return {"poll": poll.name, "status": poll.status}


def close_poll(poll_name: str):
    require_poll_administrator()
    _locked_row("Consensus Poll", poll_name)
    poll = frappe.get_doc("Consensus Poll", poll_name)
    if poll.status not in ("Open", "Scheduled"):
        frappe.throw("Only an open or scheduled poll can be closed.")
    poll.status = "Closed"
    poll.save(ignore_permissions=True)
    return {"poll": poll.name, "status": poll.status}


def cast_vote(poll_name: str, option_name: str, idempotency_key: str, eligibility_name: str | None = None, is_booth: bool = False):
    """Insert participation and anonymous ballot in one Frappe request transaction."""
    user = _user()
    poll = frappe.get_doc("Consensus Poll", poll_name)
    _assert_voting_enabled(poll)

    # Hybrid / Polling Mode Guard
    mode = getattr(poll, "polling_mode", "Digital Online Only")
    if not is_booth and mode == "Physical Booth Only":
        frappe.throw("This poll is configured for physical polling booth voting only.", frappe.ValidationError)

    _locked_row("Consensus Poll", poll.name)
    poll.reload()
    eligibility = _eligible(poll.name, user, eligibility_name=eligibility_name, lock=True)
    key_version = poll.snapshot_idempotency_hmac_key_version
    idem = idempotency_digest(poll.name, eligibility.voter_ref_digest, idempotency_key, key_version)
    existing_participation = frappe.db.get_value(
        "Consensus Participation", {"poll": poll.name, "voter_ref_digest": eligibility.voter_ref_digest},
        ["name", "voter_user"], as_dict=True, for_update=True,
    )
    if existing_participation:
        if existing_participation.voter_user != user:
            frappe.throw("Participation is already recorded for this eligibility.", frappe.PermissionError)
        ballot = frappe.db.get_value(
            "Consensus Ballot",
            {"poll": poll.name, "idempotency_hmac_key_version": key_version, "idempotency_digest": idem},
            ["receipt_code", "selected_option_label", "voting_weight", "cast_on", "ballot_hash"],
            as_dict=True, for_update=True,
        )
        if not ballot:
            frappe.throw("The vote exists, but this authenticated request cannot recover its receipt.")
        expected_option = frappe.db.get_value(
            "Consensus Poll Option", {"poll": poll.name, "option_key": option_name}, "frozen_label"
        )
        if not expected_option or ballot.selected_option_label != expected_option:
            frappe.throw("This retry does not match the original vote.")
        return {"success": True, "recovered": True, "poll": poll.name, **ballot}
    _assert_poll_open(poll)
    if poll.snapshot_state != "Complete" or eligibility.status != "Eligible":
        frappe.throw("This voter is not eligible to participate.")
    option = frappe.db.get_value(
        "Consensus Poll Option",
        {"option_key": option_name, "poll": poll.name, "enabled": 1},
        ["name", "option_key", "frozen_label"],
        as_dict=True,
    )
    if not option or not option.frozen_label:
        frappe.throw("Select an enabled option belonging to this poll.")
    _assert_otp(poll, user, eligibility)
    if frappe.db.exists("Consensus Ballot", {
        "poll": poll.name, "idempotency_hmac_key_version": key_version, "idempotency_digest": idem
    }):
        frappe.throw("This idempotency key has already been used.")
    cast_on = now_datetime()
    receipt_code = secrets.token_urlsafe(24)
    weight = float(eligibility.voting_weight)
    ballot_hash_value = ballot_hash(poll.name, receipt_code, option.name, option.frozen_label, weight, cast_on)
    frappe.get_doc({
        "doctype": "Consensus Participation", "poll": poll.name,
        "eligibility": eligibility.name, "voter_ref_digest": eligibility.voter_ref_digest,
        "voter_user": user, "participated_on": cast_on,
        "authorization_method": "Frappe User + OTP" if poll.require_otp else "Frappe User",
    }).insert(ignore_permissions=True)
    ballot_doc = frappe.get_doc({
        "doctype": "Consensus Ballot", "poll": poll.name, "receipt_code": receipt_code,
        "selected_option": option.name, "selected_option_key": option.option_key,
        "selected_option_label": option.frozen_label, "voting_weight": weight,
        "cast_on": cast_on, "ballot_hash": ballot_hash_value, "idempotency_digest": idem,
        "idempotency_hmac_key_version": key_version, "hash_format_version": "society-erp-v1",
    }).insert(ignore_permissions=True)
    # Frappe forces session user into owner fields; replace with the service account
    # within this same transaction to avoid a direct participation-to-ballot metadata link.
    frappe.db.set_value(
        "Consensus Ballot", ballot_doc.name,
        {"owner": "Administrator", "modified_by": "Administrator"}, update_modified=False,
    )
    frappe.db.set_value("Consensus Eligibility", eligibility.name, "status", "Voted", update_modified=False)
    cast_count = frappe.db.count("Consensus Participation", {"poll": poll.name})
    eligible = poll.eligible_voter_count or 1
    frappe.db.set_value(
        "Consensus Poll", poll.name,
        {"ballots_cast_count": cast_count, "turnout_percentage": round((cast_count / eligible * 100.0), 2)},
        update_modified=False,
    )
    if poll.require_otp:
        frappe.db.after_commit.add(
            lambda: frappe.cache().delete_value(
                _otp_cache_key("verified", poll.name, user, eligibility.voter_ref_digest)
            )
        )

    # Dispatch Zero-Knowledge Cast Push Notification if configured
    if getattr(poll, "send_cast_confirmation", True):
        _dispatch_cast_notification(poll, eligibility, cast_on)

    return {
        "success": True, "recovered": False, "poll": poll.name,
        "receipt_code": receipt_code, "voting_weight": weight,
        "cast_on": cast_on, "ballot_hash": ballot_hash_value,
    }


def _dispatch_cast_notification(poll, eligibility, cast_on):
    """Enqueues zero-knowledge notification to voter out-of-band channels."""
    try:
        provider = __import__("consensus.providers.registry", fromlist=["get_registered_provider"]).get_registered_provider(
            poll.snapshot_provider_key
        )
        if hasattr(provider, "send_voter_message"):
            voter_ref = decrypt_protected_value(
                eligibility.encrypted_voter_reference, eligibility.reference_nonce,
                "provider_reference_encryption", eligibility.reference_key_version,
                poll_name=poll.name, provider_key=eligibility.provider_key,
                voter_ref_digest=eligibility.voter_ref_digest,
            ).decode("utf-8")

            # Notification payload is STRICTLY ZERO-KNOWLEDGE: no option, no receipt code
            payload = {
                "poll_name": poll.name,
                "poll_title": poll.title,
                "cast_on": str(cast_on),
                "notice": "A vote has been successfully cast and recorded in the cryptographic ledger for your account.",
            }

            channels = []
            if getattr(poll, "allow_email_auth", True):
                channels.append("email")
            if getattr(poll, "allow_telegram_auth", False):
                channels.append("telegram")
            if getattr(poll, "allow_whatsapp_auth", False):
                channels.append("whatsapp")
            if getattr(poll, "allow_sms_auth", False):
                channels.append("sms")

            for ch in channels:
                frappe.db.after_commit.add(
                    lambda ch=ch: provider.send_voter_message(
                        voter_ref=voter_ref,
                        channel=ch,
                        message_type="cast_confirmation",
                        payload=payload,
                    )
                )
    except Exception:
        # Cast notification failures must never roll back a validly committed anonymous ballot
        frappe.log_error(title=f"Cast confirmation notification failed for {poll.name}")


def get_my_vote(poll_name: str, idempotency_key: str, eligibility_name: str | None = None):
    """Authenticated receipt recovery; eligibility is re-established independently."""
    user = _user()
    poll = frappe.get_doc("Consensus Poll", poll_name)
    _assert_voting_enabled(poll)
    eligibility = _eligible(poll.name, user, eligibility_name=eligibility_name)
    digest = idempotency_digest(
        poll.name, eligibility.voter_ref_digest, idempotency_key,
        poll.snapshot_idempotency_hmac_key_version,
    )
    participation = frappe.db.get_value(
        "Consensus Participation",
        {"poll": poll.name, "voter_ref_digest": eligibility.voter_ref_digest, "voter_user": user},
        "name",
    )
    if not participation:
        return {"success": False, "recovered": False, "reason": "No participation is recorded for this authenticated voter."}
    ballot = frappe.db.get_value(
        "Consensus Ballot",
        {"poll": poll.name, "idempotency_hmac_key_version": poll.snapshot_idempotency_hmac_key_version,
         "idempotency_digest": digest},
        ["receipt_code", "selected_option_label", "voting_weight", "cast_on", "ballot_hash"],
        as_dict=True,
    )
    if not ballot:
        return {"success": False, "recovered": False, "reason": "No receipt can be recovered using this voter's idempotency key."}
    return {"success": True, "recovered": True, "poll": poll.name, **ballot}


def close_expired_polls():
    """Scheduler task: transition scheduled polls and close expired polls."""
    now = now_datetime()
    for row in frappe.get_all("Consensus Poll", filters={"status": "Scheduled", "starts_at": ["<=", now]}, fields=["name"]):
        frappe.db.set_value("Consensus Poll", row.name, "status", "Open", update_modified=False)
    for row in frappe.get_all("Consensus Poll", filters={"status": "Open", "ends_at": ["<", now]}, fields=["name"]):
        frappe.db.set_value("Consensus Poll", row.name, "status", "Closed", update_modified=False)
