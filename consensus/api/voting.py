"""Authenticated voter and administrator endpoints."""
import frappe

from consensus.security.permissions import require_eligibility_officer, require_poll_administrator
from consensus.services.eligibility import (
    amend_add_voter as amend_add_voter_service,
    amend_update_voter as amend_update_voter_service,
    build_eligibility_snapshot,
    list_eligibility_amendments,
)
from consensus.services.receipts import (
    download_my_receipt,
    download_register_csv,
    download_register_pdf,
    get_public_results,
    get_published_register,
    publish_register,
    publish_results,
    verify_receipt_claims,
)
from consensus.services.voting import (
    cast_vote,
    change_vote as change_vote_service,
    close_poll,
    get_my_vote,
    open_poll,
    send_voting_otp,
    verify_voting_otp,
)


@frappe.whitelist(methods=["POST"])
def build_snapshot(poll_name):
    require_eligibility_officer()
    return build_eligibility_snapshot(poll_name)


@frappe.whitelist(methods=["POST"])
def amend_add_voter(
    poll_name,
    voter_ref,
    voter_user,
    voting_weight,
    reason,
    context_ref=None,
    voter_category=None,
    identity_fields=None,
):
    fields = frappe.parse_json(identity_fields) if isinstance(identity_fields, str) else identity_fields
    return amend_add_voter_service(
        poll_name=poll_name,
        voter_ref=voter_ref,
        voter_user=voter_user,
        voting_weight=voting_weight,
        reason=reason,
        context_ref=context_ref,
        voter_category=voter_category,
        identity_fields=fields,
    )


@frappe.whitelist(methods=["POST"])
def amend_update_voter(
    poll_name,
    eligibility_name,
    reason,
    new_voter_user=None,
    new_voting_weight=None,
    identity_fields=None,
):
    fields = frappe.parse_json(identity_fields) if isinstance(identity_fields, str) else identity_fields
    return amend_update_voter_service(
        poll_name=poll_name,
        eligibility_name=eligibility_name,
        reason=reason,
        new_voter_user=new_voter_user,
        new_voting_weight=new_voting_weight,
        identity_fields=fields,
    )


@frappe.whitelist(methods=["GET", "POST"])
def list_amendments(poll_name):
    return list_eligibility_amendments(poll_name)


@frappe.whitelist(methods=["GET", "POST"])
def search_amendable_voters(poll_name, query=""):
    require_eligibility_officer()
    q = (query or "").strip()
    params = {"poll": poll_name}
    where_search = ""
    if q:
        params["like_q"] = f"%{q}%"
        where_search = "AND (e.context_ref LIKE %(like_q)s OR e.voter_user LIKE %(like_q)s OR e.name LIKE %(like_q)s)"
    return frappe.db.sql(
        f"""
        SELECT e.name, e.context_ref, e.voter_user, e.voting_weight, e.voter_category
        FROM `tabConsensus Eligibility` e
        WHERE e.poll = %(poll)s
          AND e.status = 'Eligible'
          AND NOT EXISTS (
              SELECT 1 FROM `tabConsensus Participation` p
              WHERE p.poll = e.poll AND p.eligibility = e.name
          )
          {where_search}
        ORDER BY e.context_ref ASC, e.voter_user ASC
        LIMIT 30
        """,
        params,
        as_dict=True,
    )


@frappe.whitelist(methods=["GET", "POST"])
def get_casted_voters(poll_name, query="", limit=200):
    require_eligibility_officer()
    poll = frappe.db.get_value(
        "Consensus Poll",
        poll_name,
        ["name", "status", "ballot_privacy", "eligible_voter_count"],
        as_dict=True,
    )
    if not poll:
        frappe.throw("Poll not found.", frappe.DoesNotExistError)
    if (poll.ballot_privacy or "Secret Ballot") != "Open Ballot (Roll-Call)":
        frappe.throw("Cast vote list is available only for Open Ballot (Roll-Call) polls.", frappe.PermissionError)
    if poll.status != "Open":
        frappe.throw("Cast vote list is available only while the poll is Open.", frappe.ValidationError)

    q = (query or "").strip()
    row_limit = min(max(int(limit or 200), 1), 1500)
    params = {"poll": poll_name}
    where_search = ""
    if q:
        params["like_q"] = f"%{q}%"
        where_search = (
            "AND (e.context_ref LIKE %(like_q)s OR p.voter_user LIKE %(like_q)s "
            "OR e.voter_category LIKE %(like_q)s OR p.authorization_method LIKE %(like_q)s "
            "OR b.selected_option_label LIKE %(like_q)s)"
        )

    rows = frappe.db.sql(
        f"""
        SELECT
            p.name AS participation_name,
            e.name AS eligibility_name,
            e.context_ref,
            p.voter_user,
            e.voter_category,
            e.voting_weight,
            p.participated_on,
            p.authorization_method,
            p.change_count,
            p.last_changed_on,
            b.selected_option_label,
            b.selected_option_key
        FROM `tabConsensus Participation` p
        LEFT JOIN `tabConsensus Eligibility` e ON e.name = p.eligibility
        LEFT JOIN `tabConsensus Ballot` b
            ON b.name = p.active_ballot AND b.poll = p.poll AND IFNULL(b.superseded, 0) = 0
        WHERE p.poll = %(poll)s
          {where_search}
        ORDER BY p.participated_on DESC, e.context_ref ASC
        LIMIT {row_limit}
        """,
        params,
        as_dict=True,
    )
    total_cast = frappe.db.count("Consensus Participation", {"poll": poll_name})
    matched_count = (
        total_cast
        if not q
        else frappe.db.sql(
            f"""
            SELECT COUNT(*)
            FROM `tabConsensus Participation` p
            LEFT JOIN `tabConsensus Eligibility` e ON e.name = p.eligibility
            LEFT JOIN `tabConsensus Ballot` b
                ON b.name = p.active_ballot AND b.poll = p.poll AND IFNULL(b.superseded, 0) = 0
            WHERE p.poll = %(poll)s
              {where_search}
            """,
            params,
        )[0][0]
    )
    return {
        "poll": poll.name,
        "status": poll.status,
        "ballot_privacy": poll.ballot_privacy,
        "total_cast": int(total_cast or 0),
        "matched_count": int(matched_count or 0),
        "eligible_voter_count": int(poll.eligible_voter_count or 0),
        "voters": rows,
    }


@frappe.whitelist(methods=["GET", "POST"])
def get_running_option_tally(poll_name):
    require_eligibility_officer()
    poll = frappe.db.get_value(
        "Consensus Poll",
        poll_name,
        ["name", "status", "ballot_privacy", "eligible_voter_count"],
        as_dict=True,
    )
    if not poll:
        frappe.throw("Poll not found.", frappe.DoesNotExistError)
    if (poll.ballot_privacy or "Secret Ballot") != "Open Ballot (Roll-Call)":
        frappe.throw("Running vote tally is available only for Open Ballot (Roll-Call) polls.", frappe.PermissionError)
    if poll.status != "Open":
        frappe.throw("Running vote tally is available only while the poll is Open.", frappe.ValidationError)

    rows = frappe.db.sql(
        """
        SELECT
            COALESCE(o.option_key, b.selected_option_key) AS option_key,
            COALESCE(NULLIF(o.option_label, ''), NULLIF(o.frozen_label, ''), b.selected_option_label, b.selected_option_key) AS option_label,
            COUNT(b.name) AS ballot_count,
            COALESCE(SUM(b.voting_weight), 0) AS total_weight
        FROM `tabConsensus Ballot` b
        INNER JOIN `tabConsensus Participation` p
            ON p.active_ballot = b.name AND p.poll = b.poll
        LEFT JOIN `tabConsensus Poll Option` o
            ON o.poll = b.poll AND o.option_key = b.selected_option_key
        WHERE b.poll = %(poll)s
          AND IFNULL(b.superseded, 0) = 0
        GROUP BY option_key, option_label
        ORDER BY ballot_count DESC, option_label ASC
        """,
        {"poll": poll_name},
        as_dict=True,
    )
    total_cast = frappe.db.count("Consensus Participation", {"poll": poll_name})
    return {
        "poll": poll.name,
        "status": poll.status,
        "ballot_privacy": poll.ballot_privacy,
        "total_cast": int(total_cast or 0),
        "eligible_voter_count": int(poll.eligible_voter_count or 0),
        "options": [
            {
                "option_key": r.option_key,
                "option_label": r.option_label,
                "ballot_count": int(r.ballot_count or 0),
                "total_weight": float(r.total_weight or 0.0),
            }
            for r in rows
        ],
    }


@frappe.whitelist(methods=["GET", "POST"])
def download_casted_voters_csv(poll_name):
    import csv
    import io

    data = get_casted_voters(poll_name=poll_name, query="", limit=1500)
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow([
        "S.No",
        "Flat / Context Ref",
        "Voter User (Email)",
        "Category",
        "Vote Cast",
        "Voting Weight",
        "Participated On",
        "Authorization Method",
        "Vote Changes",
    ])
    for idx, row in enumerate(data["voters"], start=1):
        writer.writerow([
            idx,
            row.get("context_ref") or "",
            row.get("voter_user") or "",
            row.get("voter_category") or "",
            row.get("selected_option_label") or "",
            f"{float(row.get('voting_weight') or 0):.3f}",
            str(row.get("participated_on") or ""),
            row.get("authorization_method") or "",
            int(row.get("change_count") or 0),
        ])

    frappe.response["filename"] = f"{poll_name}_casted_voters.csv"
    frappe.response["filecontent"] = buf.getvalue()
    frappe.response["type"] = "download"


@frappe.whitelist(methods=["POST"])
def open(poll_name):
    require_poll_administrator()
    return open_poll(poll_name)


@frappe.whitelist(methods=["POST"])
def close(poll_name):
    require_poll_administrator()
    return close_poll(poll_name)


@frappe.whitelist(methods=["GET", "POST"])
def list_my_polls():
    user = frappe.session.user
    if not user or user == "Guest":
        frappe.throw("Authentication is required.", frappe.PermissionError)
    rows = frappe.get_all(
        "Consensus Eligibility", filters={"voter_user": user, "status": ["in", ["Eligible", "Voted"]]},
        fields=["name", "poll", "status", "context_ref", "voting_weight"],
    )
    result = []
    for row in rows:
        poll = frappe.db.get_value(
            "Consensus Poll", row.poll,
            [
                "name", "title", "frozen_title", "status", "starts_at", "ends_at", "require_otp",
                "approved_publication_id", "register_published", "results_published",
                "ballots_cast_count", "eligible_voter_count", "turnout_percentage", "description"
            ],
            as_dict=True,
        )
        if poll:
            cast_count = frappe.db.count("Consensus Participation", {"poll": row.poll})
            eligible = poll.get("eligible_voter_count") or frappe.db.count("Consensus Eligibility", {"poll": row.poll}) or 0
            pct = round((cast_count / eligible * 100.0), 2) if eligible else 0.0
            if poll.get("ballots_cast_count") != cast_count or poll.get("turnout_percentage") != pct:
                frappe.db.set_value(
                    "Consensus Poll", row.poll,
                    {"ballots_cast_count": cast_count, "turnout_percentage": pct},
                    update_modified=False,
                )
            poll["ballots_cast_count"] = cast_count
            poll["turnout_percentage"] = pct

            if not poll.get("approved_publication_id"):
                scope_pub = frappe.db.get_value(
                    "Consensus Poll Scope",
                    {"parent": row.poll, "scope_type": "publication"},
                    "entity_ref",
                )
                if scope_pub:
                    poll["approved_publication_id"] = scope_pub
            poll_info = dict(poll)
            poll_info.pop("name", None)
            result.append({
                "name": row.name,
                "eligibility_name": row.name,
                "poll": row.poll,
                "context_ref": row.context_ref,
                "voting_weight": row.voting_weight,
                **poll_info,
                "eligibility_status": row.status,
            })
    return result


@frappe.whitelist(methods=["GET", "POST"])
def get_poll_options(poll_name):
    user = frappe.session.user
    if not user or user == "Guest":
        frappe.throw("Authentication is required.", frappe.PermissionError)
    eligibility = frappe.db.get_value(
        "Consensus Eligibility",
        {"poll": poll_name, "voter_user": user},
        ["name", "status", "context_ref", "voting_weight"],
        as_dict=True,
    )
    poll = frappe.get_doc("Consensus Poll", poll_name)
    user_roles = frappe.get_roles(user)
    is_admin = bool({"System Manager", "Consensus Administrator"} & set(user_roles))

    if not eligibility and not is_admin and poll.status != "Closed":
        frappe.throw("You are not allocated to this poll.", frappe.PermissionError)

    pub_id = poll.approved_publication_id
    if not pub_id and poll.scope_selections:
        for scope in poll.scope_selections:
            if scope.scope_type == "publication" and scope.entity_ref:
                pub_id = scope.entity_ref
                break

    pub_info = None
    if pub_id and frappe.db.exists("Electorate Publication", pub_id):
        pub_info = frappe.db.get_value(
            "Electorate Publication", pub_id,
            ["name", "title", "status", "electorate_content_hash", "published_on", "approval_certified_on"],
            as_dict=True,
        )

    options = frappe.get_all(
        "Consensus Poll Option", filters={"poll": poll_name, "enabled": 1},
        fields=["option_key", "option_label", "frozen_label", "frozen_display_order", "description"],
        order_by="frozen_display_order asc",
    )

    cast_count = frappe.db.count("Consensus Participation", {"poll": poll.name})
    eligible = poll.eligible_voter_count or frappe.db.count("Consensus Eligibility", {"poll": poll.name}) or 0
    pct = round((cast_count / eligible * 100.0), 2) if eligible else 0.0
    if poll.ballots_cast_count != cast_count or poll.turnout_percentage != pct:
        frappe.db.set_value(
            "Consensus Poll", poll.name,
            {"ballots_cast_count": cast_count, "turnout_percentage": pct},
            update_modified=False,
        )
        poll.ballots_cast_count = cast_count
        poll.turnout_percentage = pct

    return {
        "poll": poll.name,
        "title": poll.frozen_title or poll.title,
        "description": poll.description or "",
        "status": poll.status,
        "ballot_privacy": poll.ballot_privacy or "Secret Ballot",
        "allow_vote_change": bool(
            poll.ballot_privacy == "Open Ballot (Roll-Call)" and getattr(poll, "allow_vote_change", 0)
        ),
        "allow_eligibility_amendments": bool(
            poll.ballot_privacy == "Open Ballot (Roll-Call)" and getattr(poll, "allow_eligibility_amendments", 0)
        ),
        "enable_signed_confirmation": bool(
            poll.ballot_privacy == "Open Ballot (Roll-Call)" and getattr(poll, "enable_signed_confirmation", 0)
        ),
        "approval_declaration_text": getattr(poll, "approval_declaration_text", None) or "",
        "snapshot_amendment_count": int(getattr(poll, "snapshot_amendment_count", 0) or 0),
        "starts_at": poll.starts_at,
        "ends_at": poll.ends_at,
        "require_otp": bool(poll.require_otp),
        "allow_email_auth": bool(getattr(poll, "allow_email_auth", True)),
        "allow_telegram_auth": bool(getattr(poll, "allow_telegram_auth", False)),
        "telegram_bot_username": getattr(poll, "telegram_bot_username", None),
        "allow_whatsapp_auth": bool(getattr(poll, "allow_whatsapp_auth", False)),
        "whatsapp_bot_number": getattr(poll, "whatsapp_bot_number", None),
        "allow_sms_auth": bool(getattr(poll, "allow_sms_auth", False)),
        "approved_publication_id": pub_id,
        "publication_info": pub_info,
        "register_published": bool(poll.register_published),
        "register_hash": poll.register_hash if poll.register_published else None,
        "results_published": bool(poll.results_published),
        "ballots_cast_count": cast_count,
        "eligible_voter_count": eligible,
        "turnout_percentage": pct,
        "my_eligibility": eligibility,
        "options": options,
    }


@frappe.whitelist(methods=["POST"])
def send_otp(poll_name, eligibility_name=None, channel=None):
    return send_voting_otp(poll_name, eligibility_name=eligibility_name, channel=channel)


@frappe.whitelist(methods=["POST"])
def verify_otp(poll_name, code, eligibility_name=None):
    return verify_voting_otp(poll_name, code, eligibility_name=eligibility_name)


@frappe.whitelist(methods=["POST"])
def cast(poll_name, option_key, idempotency_key, eligibility_name=None):
    return cast_vote(poll_name, option_key, idempotency_key, eligibility_name=eligibility_name)


@frappe.whitelist(methods=["POST"])
def change_vote(poll_name, option_key, idempotency_key=None, eligibility_name=None):
    return change_vote_service(poll_name, option_key, idempotency_key=idempotency_key, eligibility_name=eligibility_name)


@frappe.whitelist(methods=["POST"])
def recover(poll_name, idempotency_key=None, eligibility_name=None):
    try:
        return get_my_vote(poll_name, idempotency_key=idempotency_key, eligibility_name=eligibility_name)
    except frappe.PermissionError:
        return {"success": False, "recovered": False, "reason": "Your account is not allocated to vote in this poll."}


@frappe.whitelist(methods=["POST"])
def download_receipt(poll_name, idempotency_key=None, eligibility_name=None):
    return download_my_receipt(poll_name, idempotency_key=idempotency_key, eligibility_name=eligibility_name)


@frappe.whitelist(methods=["POST"])
def publish_ballot_register(poll_name):
    return publish_register(poll_name)


@frappe.whitelist(allow_guest=True, methods=["GET", "POST"])
def public_ballot_register(poll_name):
    return get_published_register(poll_name)


@frappe.whitelist(allow_guest=True, methods=["GET", "POST"])
def verify_public_receipt(poll_name, receipt_code, ballot_hash, option, weight):
    return verify_receipt_claims(poll_name, receipt_code, ballot_hash, option, weight)


@frappe.whitelist(allow_guest=True, methods=["GET", "POST"])
def download_public_register_csv(poll_name):
    return download_register_csv(poll_name)


@frappe.whitelist(allow_guest=True, methods=["GET", "POST"])
def download_public_register_pdf(poll_name):
    return download_register_pdf(poll_name)


@frappe.whitelist(methods=["POST"])
def publish_poll_results(poll_name):
    return publish_results(poll_name)


@frappe.whitelist(allow_guest=True, methods=["GET", "POST"])
def public_poll_results(poll_name):
    return get_public_results(poll_name)


@frappe.whitelist(methods=["GET", "POST"])
def get_poll_turnout(poll_name):
    require_poll_administrator()
    cast_count = frappe.db.count("Consensus Participation", {"poll": poll_name})
    eligible = frappe.db.get_value("Consensus Poll", poll_name, "eligible_voter_count") or 0
    pct = round((cast_count / eligible * 100.0), 2) if eligible else 0.0
    return {
        "cast_count": cast_count,
        "eligible_count": eligible,
        "turnout_percentage": pct,
    }


@frappe.whitelist(allow_guest=True, methods=["GET", "POST"])
def get_ballot_canonical_text(poll_name, receipt_code):
    import json
    req = getattr(frappe.local, "request", None)
    if req:
        ip = (
            (frappe.get_request_header("CF-Connecting-IP") or "").strip()
            or (frappe.get_request_header("X-Forwarded-For") or "").split(",")[0].strip()
            or getattr(req, "remote_addr", "unknown")
        )
        cache_key = f"consensus_rl:ballot_canon:{ip}"
        count = int(frappe.cache().get_value(cache_key) or 0)
        if count >= 30:
            frappe.throw("Too many requests. Please try again later.", frappe.ValidationError)
        frappe.cache().set_value(cache_key, count + 1, expires_in_sec=60)

    ballot = frappe.db.get_value(
        "Consensus Ballot",
        {"poll": poll_name, "receipt_code": receipt_code, "superseded": 0},
        ["receipt_code", "selected_option", "selected_option_label", "voting_weight", "cast_on", "ballot_hash"],
        as_dict=True,
    )
    if not ballot:
        frappe.throw("Ballot not found.")
    payload = {
        "poll": poll_name,
        "receipt_code": ballot.receipt_code,
        "selected_option": ballot.selected_option,
        "option_label": ballot.selected_option_label,
        "voting_weight": f"{float(ballot.voting_weight):.3f}",
        "cast_on": str(ballot.cast_on),
    }
    canonical = json.dumps(payload, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    return {
        "canonical_text": canonical,
        "ballot_hash": ballot.ballot_hash,
    }


# ==============================================================================
# In-Person Polling Booth & Kiosk Whitelisted APIs
# ==============================================================================

@frappe.whitelist(methods=["GET", "POST"])
def search_booth_voters(poll_name, query=None):
    from consensus.services.booth import search_booth_electorate
    return search_booth_electorate(poll_name, query=query)


@frappe.whitelist(methods=["POST"])
def issue_booth_pin(poll_name, eligibility_name):
    from consensus.services.booth import issue_booth_pin as _issue_pin
    return _issue_pin(poll_name, eligibility_name)


@frappe.whitelist(allow_guest=True, methods=["POST"])
def kiosk_activate_ballot(poll_name, pin):
    from consensus.services.booth import activate_kiosk_ballot
    return activate_kiosk_ballot(poll_name, pin)


@frappe.whitelist(allow_guest=True, methods=["POST"])
def kiosk_cast_vote(poll_name, option_key, kiosk_session_token):
    from consensus.services.booth import kiosk_cast_vote as _kiosk_cast
    return _kiosk_cast(poll_name, option_key, kiosk_session_token)


@frappe.whitelist(allow_guest=True, methods=["GET", "POST"])
def get_register_canonical_text(poll_name):
    import json
    from consensus.services.hashes import public_register_rows
    poll = frappe.db.get_value("Consensus Poll", poll_name, ["status", "register_published", "register_hash"], as_dict=True)
    if not poll or poll.status != "Closed" or not poll.register_published:
        frappe.throw("Published register is not available.")
    rows = public_register_rows(poll_name)
    canonical = json.dumps(rows, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    return {
        "canonical_text": canonical,
        "register_hash": poll.register_hash,
    }


@frappe.whitelist(methods=["GET", "POST"])
def get_signed_confirmation_status(poll_name, eligibility_name=None):
    from consensus.services.signed_confirmation import get_confirmation_status
    return get_confirmation_status(poll_name, eligibility_name=eligibility_name)


@frappe.whitelist(methods=["GET", "POST"])
def download_blank_approval_pdf(poll_name, eligibility_name=None):
    from consensus.services.signed_confirmation import download_blank_pdf
    return download_blank_pdf(poll_name, eligibility_name=eligibility_name)


@frappe.whitelist(methods=["POST"])
def submit_signature_confirmation(poll_name, method, consent_accepted=1, signature_data=None, eligibility_name=None):
    from consensus.services.signed_confirmation import submit_online_signature
    return submit_online_signature(
        poll_name,
        method=method,
        consent_accepted=consent_accepted,
        signature_data=signature_data,
        eligibility_name=eligibility_name,
    )


@frappe.whitelist(methods=["POST"])
def upload_signed_approval_pdf(poll_name, eligibility_name=None, consent_accepted=1):
    from consensus.services.signed_confirmation import upload_signed_pdf
    return upload_signed_pdf(
        poll_name,
        eligibility_name=eligibility_name,
        consent_accepted=consent_accepted,
    )


@frappe.whitelist(methods=["POST"])
def reset_signed_confirmation(poll_name, eligibility_name=None, reason=None):
    from consensus.services.signed_confirmation import reset_confirmation
    return reset_confirmation(
        poll_name,
        eligibility_name=eligibility_name,
        reason=reason,
    )


@frappe.whitelist(methods=["GET", "POST"])
def download_signed_approval_pdf(poll_name, eligibility_name=None, kind="generated"):
    from consensus.services.signed_confirmation import download_my_confirmation_pdf
    return download_my_confirmation_pdf(poll_name, eligibility_name=eligibility_name, kind=kind)


@frappe.whitelist(methods=["GET", "POST"])
def download_all_signatures_zip(poll_name):
    from consensus.services.signed_confirmation import export_signatures_zip
    return export_signatures_zip(poll_name)
