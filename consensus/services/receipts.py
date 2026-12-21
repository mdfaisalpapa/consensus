"""Transient signed PDF receipts and anonymous public register services."""
from __future__ import annotations

import base64
import io
import math
import re
from urllib.parse import urlencode
from xml.sax.saxutils import escape

import frappe
from frappe.utils import get_datetime

from consensus.security.secrets import resolve_secret
from consensus.services.eligibility import get_frozen_identity
from consensus.services.hashes import (
    ballot_hash,
    public_projection,
    public_register_rows,
    register_hash,
)


def _signer(poll):
    from asn1crypto import keys, pem, x509
    from pyhanko.sign.signers import SimpleSigner
    from pyhanko_certvalidator.registry import SimpleCertificateStore

    version = poll.snapshot_signing_key_version
    key_pem, _ = resolve_secret("pdf_signing", version)
    certificate_url = frappe.get_single("Voting Integration Settings").signing_certificate
    if not certificate_url:
        frappe.throw("A public certificate must be configured before signed receipts can be generated.")
    certificate_path = frappe.get_doc("File", {"file_url": certificate_url}).get_full_path()
    certificate_pem = open(certificate_path, "rb").read()
    if not pem.detect(key_pem):
        frappe.throw("SecretResolver must return a PEM encoded signing key.")
    _, _, key_der = pem.unarmor(key_pem)
    _, _, cert_der = pem.unarmor(certificate_pem)
    private_key = keys.PrivateKeyInfo.load(key_der)
    certificate = x509.Certificate.load(cert_der)
    registry = SimpleCertificateStore()
    registry.register(certificate)
    return SimpleSigner(certificate, private_key, registry)


def _qr_url(poll, ballot):
    option_b64 = base64.urlsafe_b64encode(
        ballot.selected_option_label.encode("utf-8")
    ).decode("ascii").rstrip("=")
    claims = {
        "poll": poll.name, "receipt": ballot.receipt_code, "hash": ballot.ballot_hash,
        "option": option_b64, "weight": f"{float(ballot.voting_weight):.3f}",
    }
    return frappe.utils.get_url() + "/consensus-register?" + urlencode(claims)


def _make_pdf(poll, ballot, identity):
    from reportlab.graphics.barcode import qr
    from reportlab.graphics.shapes import Circle, Drawing, PolyLine
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
    from reportlab.lib.units import mm
    from reportlab.platypus import Image, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

    settings = frappe.get_single("Voting Integration Settings")
    fields = identity.get("fields", [])
    if not fields or any(row.get("required") and not str(row.get("value", "")).strip() for row in fields):
        frappe.throw("Frozen receipt identity is incomplete; signed receipt generation is blocked.")
    buffer = io.BytesIO()
    styles = getSampleStyleSheet()
    styles.add(ParagraphStyle(name="ConsensusHash", parent=styles["Normal"], fontName="Courier", fontSize=7))
    doc = SimpleDocTemplate(buffer, pagesize=A4, rightMargin=18*mm, leftMargin=18*mm,
                            topMargin=15*mm, bottomMargin=15*mm)
    story = []
    if settings.logo:
        try:
            logo_path = frappe.get_doc("File", {"file_url": settings.logo}).get_full_path()
            story.append(Image(logo_path, width=35*mm, height=18*mm, kind="proportional"))
        except Exception as exc:
            raise frappe.ValidationError("Configured receipt logo is unavailable.") from exc
    story.extend([
        Paragraph(escape(settings.organisation_label or "Consensus"), styles["Heading2"]),
        Paragraph("VOTING RECEIPT", styles["Title"]),
        Spacer(1, 4*mm),
    ])
    rows = [["Poll", poll.frozen_title or poll.title], ["Poll reference", poll.name]]
    is_one_vote_per_flat = getattr(poll, "rule_key", None) == "one_vote_per_flat"
    for field in sorted(fields, key=lambda item: (item.get("display_order", 0), item.get("key", ""))):
        if is_one_vote_per_flat and field.get("key") == "uds":
            continue
        rows.append([field.get("label", field["key"]), field.get("value", "")])
    rows.extend([
        ["Selected option", ballot.selected_option_label],
        ["Voting weight", f"{float(ballot.voting_weight):.3f}"],
        ["Receipt code", ballot.receipt_code],
        ["Date and time", str(ballot.cast_on)],
        ["SHA-256 ballot hash", Paragraph(escape(ballot.ballot_hash), styles["ConsensusHash"])],
    ])
    table = Table(rows, colWidths=[45*mm, 129*mm])
    table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#eeeeee")),
        ("GRID", (0, 0), (-1, -1), .4, colors.HexColor("#bbbbbb")),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("FONTNAME", (0, 0), (0, -1), "Helvetica-Bold"),
        ("FONTSIZE", (0, 0), (-1, -1), 8),
        ("LEFTPADDING", (0, 0), (-1, -1), 5),
        ("RIGHTPADDING", (0, 0), (-1, -1), 5),
        ("TOPPADDING", (0, 0), (-1, -1), 4),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
    ]))
    story.extend([table, Spacer(1, 5*mm)])

    # QR verification section
    qr_value = _qr_url(poll, ballot)
    widget = qr.QrCodeWidget(qr_value)
    x1, y1, x2, y2 = widget.getBounds()
    drawing = Drawing(26*mm, 26*mm, transform=[26*mm/(x2-x1),0,0,26*mm/(y2-y1),0,0])
    drawing.add(widget)
    is_open_ballot = getattr(poll, "ballot_privacy", "Secret Ballot") == "Open Ballot (Roll-Call)"
    qr_desc = (
        "Scan this QR code after the poll closes and the register is published to verify your recorded vote "
        "claims directly against the published register. The cryptographic ballot hash confirms your final vote "
        "was counted accurately."
        if is_open_ballot
        else "Scan this QR code after the poll closes and the register is published to compare your anonymous "
        "ballot claims directly against the published register. The cryptographic ballot hash confirms your vote "
        "was counted without revealing voter identity."
    )
    qr_info = Paragraph(
        f"<font size=8><b>Receipt Verification QR Code</b><br/>"
        f"{qr_desc}<br/>"
        "<i>Note: QR register verification becomes available only after voting closes and the register is published. "
        "Digital signature verification is provided natively in Adobe Acrobat Reader &mdash; click the digital "
        "signature block below to view certificate properties and validation status.</i></font>",
        styles["Normal"]
    )
    qr_table = Table([[drawing, qr_info]], colWidths=[30*mm, 144*mm])
    qr_table.setStyle(TableStyle([
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ("LEFTPADDING", (0, 0), (-1, -1), 2),
        ("RIGHTPADDING", (0, 0), (-1, -1), 4),
        ("TOPPADDING", (0, 0), (-1, -1), 4),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
    ]))
    story.extend([qr_table, Spacer(1, 10*mm)])

    doc.build(story)
    return buffer.getvalue()


def _signed_pdf(poll, ballot, identity):
    from pyhanko.pdf_utils.incremental_writer import IncrementalPdfFileWriter
    from pyhanko.sign import signers
    from pyhanko.sign.fields import SigFieldSpec
    from pyhanko.sign.signers import PdfSignatureMetadata
    from pyhanko.stamp import TextStampStyle

    unsigned = _make_pdf(poll, ballot, identity)
    output = io.BytesIO()
    writer = IncrementalPdfFileWriter(io.BytesIO(unsigned))
    settings = frappe.get_single("Voting Integration Settings")
    signer = _signer(poll)
    signer_display = settings.signer_display_name or settings.organisation_label or "Consensus Authority"
    reason = settings.signature_reason or "Voting receipt verification"
    location = settings.organisation_label or "Consensus Association Portal"

    pdf_signer = signers.PdfSigner(
        PdfSignatureMetadata(
            field_name="ConsensusSignature", md_algorithm="sha256",
            reason=reason,
            location=location,
        ),
        signer=signer,
        stamp_style=TextStampStyle(
            stamp_text="Digitally signed by %(signer)s\nDate: %(ts)s\nReason: %(reason)s\nLocation: %(location)s\n(Click to verify digital signature)",
        ),
        new_field_spec=SigFieldSpec(
            sig_field_name="ConsensusSignature", on_page=-1,
            box=(51, 30, 544, 90), readable_field_name="Consensus Digital Signature",
        ),
    )
    pdf_signer.sign_pdf(
        writer, output=output,
        appearance_text_params={
            "signer": signer_display,
            "reason": reason,
            "location": location,
        },
    )
    result = output.getvalue()
    if not result.startswith(b"%PDF") or b"/ByteRange" not in result:
        frappe.throw("PDF signing failed; no signed receipt is available.")
    return result


def receipt_bytes(poll_name: str, receipt_code: str, eligibility_name: str):
    poll = frappe.get_doc("Consensus Poll", poll_name)
    ballot = frappe.db.get_value(
        "Consensus Ballot", {"poll": poll.name, "receipt_code": receipt_code, "superseded": 0},
        ["selected_option", "selected_option_label", "voting_weight", "cast_on", "ballot_hash",
         "receipt_code"], as_dict=True,
    )
    if not ballot:
        frappe.throw("Ballot receipt was not found.")
    eligibility = frappe.get_doc("Consensus Eligibility", eligibility_name)
    if eligibility.poll != poll.name:
        frappe.throw("Receipt identity allocation does not match this poll.")
    identity = get_frozen_identity(eligibility.name)
    return _signed_pdf(poll, ballot, identity)


def download_my_receipt(poll_name: str, idempotency_key: str | None = None, eligibility_name: str | None = None):
    from consensus.services.voting import _eligible, _user, get_my_vote
    result = get_my_vote(poll_name, idempotency_key=idempotency_key, eligibility_name=eligibility_name)
    if not result or not result.get("receipt_code"):
        reason = result.get("reason") if isinstance(result, dict) else "No receipt can be recovered."
        frappe.throw(reason)
    eligibility = _eligible(poll_name, _user(), eligibility_name=eligibility_name)
    content = receipt_bytes(poll_name, result["receipt_code"], eligibility.name)
    frappe.local.response.filename = f"Consensus-Receipt-{result['receipt_code']}.pdf"
    frappe.local.response.filecontent = content
    frappe.local.response.type = "download"
    frappe.local.response.display_content_as = "attachment"
    return


def publish_register(poll_name: str):
    from consensus.security.permissions import require_poll_administrator
    require_poll_administrator()
    poll = frappe.get_doc("Consensus Poll", poll_name)
    if poll.status != "Closed":
        frappe.throw("Only closed polls can publish the anonymous ballot register.")
    if not poll.publish_anonymous_register:
        frappe.throw("Register publication is disabled for this poll.")
    rows = public_register_rows(poll.name)
    digest = register_hash(rows)
    frappe.db.set_value("Consensus Poll", poll.name, {
        "register_published": 1, "register_hash": digest, "published_on": get_datetime()
    }, update_modified=False)
    return {"poll": poll.name, "register_hash": digest, "ballot_count": len(rows)}


def get_published_register(poll_name: str):
    poll = frappe.db.get_value("Consensus Poll", poll_name,
                               ["status", "register_published", "register_hash", "frozen_title", "published_on"],
                               as_dict=True)
    if not poll or poll.status != "Closed" or not poll.register_published:
        frappe.throw("This public ballot register is not available.")
    rows = public_register_rows(poll_name)
    if register_hash(rows) != poll.register_hash:
        frappe.throw("Published ballot register integrity check failed.")
    return {
        "poll": poll_name, "title": poll.frozen_title, "published_on": poll.published_on,
        "register_hash": poll.register_hash, "ballots": public_projection(rows),
    }


def verify_receipt_claims(poll_name: str, receipt_code: str, ballot_hash_claim: str, option: str, weight: str):
    """Guest verification compares anonymous QR claims against a verified public register."""
    if (
        not isinstance(poll_name, str) or not poll_name or len(poll_name) > 140
        or not isinstance(receipt_code, str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,128}", receipt_code)
        or not isinstance(ballot_hash_claim, str) or not re.fullmatch(r"[a-fA-F0-9]{64}", ballot_hash_claim)
    ):
        return {"valid": False}
    try:
        if not isinstance(option, str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,2048}", option):
            raise ValueError
        padded = option + "=" * (-len(option) % 4)
        label = base64.urlsafe_b64decode(padded.encode("ascii")).decode("utf-8")
        weight_value = float(weight)
        if not math.isfinite(weight_value) or weight_value <= 0:
            raise ValueError
    except (TypeError, ValueError, UnicodeError):
        return {"valid": False}
    register = get_published_register(poll_name)
    match = next((row for row in register["ballots"] if row["receipt_code"] == receipt_code), None)
    if not match:
        return {"valid": False, "register_hash": register["register_hash"]}
    stored = frappe.db.get_value(
        "Consensus Ballot", {"poll": poll_name, "receipt_code": receipt_code, "superseded": 0},
        ["selected_option", "voting_weight", "cast_on", "ballot_hash"], as_dict=True,
    )
    recomputed = ballot_hash(
        poll_name, receipt_code, stored.selected_option, match["selected_option_label"],
        stored.voting_weight, stored.cast_on,
    ) if stored else None
    valid = (
        match["ballot_hash"] == ballot_hash_claim.lower()
        and match["selected_option_label"] == label
        and f"{float(match['voting_weight']):.3f}" == f"{weight_value:.3f}"
        and recomputed == stored.ballot_hash == match["ballot_hash"]
    )
    return {"valid": valid, "receipt_code": receipt_code,
            "register_hash": register["register_hash"], "ballot": match}


def download_register_csv(poll_name: str):
    import csv
    register = get_published_register(poll_name)
    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(["Receipt Code", "Selected Option", "Voting Weight", "Ballot Hash"])
    for row in register["ballots"]:
        writer.writerow([row["receipt_code"], row["selected_option_label"],
                         f"{float(row['voting_weight']):.3f}", row["ballot_hash"]])
    frappe.local.response.filename = f"Consensus-Register-{poll_name}.csv"
    frappe.local.response.filecontent = output.getvalue()
    frappe.local.response.type = "download"


def download_register_pdf(poll_name: str):
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import A4, landscape
    from reportlab.platypus import SimpleDocTemplate, Table, TableStyle, Paragraph, Spacer
    from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
    from pyhanko.pdf_utils.incremental_writer import IncrementalPdfFileWriter
    from pyhanko.sign import signers
    from pyhanko.sign.fields import SigFieldSpec
    from pyhanko.sign.signers import PdfSignatureMetadata
    from pyhanko.stamp import TextStampStyle

    poll = frappe.get_doc("Consensus Poll", poll_name)
    register = get_published_register(poll_name)
    settings = frappe.get_single("Voting Integration Settings")

    out = io.BytesIO()
    doc = SimpleDocTemplate(
        out, pagesize=landscape(A4),
        leftMargin=30, rightMargin=30, topMargin=30, bottomMargin=85,
    )
    styles = getSampleStyleSheet()
    title_style = ParagraphStyle(
        "RegTitle", parent=styles["Heading1"], fontSize=16, leading=20, textColor=colors.HexColor("#1e3a8a")
    )
    meta_style = ParagraphStyle(
        "RegMeta", parent=styles["Normal"], fontSize=9, leading=13, textColor=colors.HexColor("#475569")
    )
    cell_style = ParagraphStyle(
        "RegCell", parent=styles["Normal"], fontSize=8, leading=10, fontName="Courier"
    )

    story = [
        Paragraph(f"<b>Official Anonymous Ballot Register</b>", title_style),
        Spacer(1, 4),
        Paragraph(
            f"<b>Poll:</b> {poll.frozen_title or poll.title} ({poll.name}) | <b>Status:</b> Closed &amp; Published<br/>"
            f"<b>Published On:</b> {poll.published_on or 'N/A'} | <b>Total Ballots Cast:</b> {len(register['ballots'])}<br/>"
            f"<b>Register Integrity SHA-256 Hash:</b> {register['register_hash']}",
            meta_style,
        ),
        Spacer(1, 10),
    ]

    header_row = ["Receipt Code", "Selected Option", "Weight", "Ballot Hash (SHA-256)"]
    rows = [header_row]
    for r in register["ballots"]:
        rows.append([
            Paragraph(r["receipt_code"], cell_style),
            Paragraph(r["selected_option_label"], styles["Normal"]),
            f"{float(r['voting_weight']):.3f}",
            Paragraph(r["ballot_hash"], cell_style),
        ])

    table = Table(rows, colWidths=[180, 150, 60, 380], repeatRows=1)
    table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#f1f5f9")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.HexColor("#0f172a")),
        ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
        ("FONTSIZE", (0, 0), (-1, 0), 9),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ("TOPPADDING", (0, 0), (-1, -1), 4),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
    ]))
    story.append(table)
    doc.build(story)

    unsigned_pdf = out.getvalue()

    # Digitally sign the PDF using pyHanko
    try:
        signed_out = io.BytesIO()
        writer = IncrementalPdfFileWriter(io.BytesIO(unsigned_pdf))
        signer = _signer(poll)
        signer_display = settings.signer_display_name or settings.organisation_label or "Consensus Authority"
        reason = "Official published ballot register certification"
        location = settings.organisation_label or "Consensus Association Portal"

        pdf_signer = signers.PdfSigner(
            PdfSignatureMetadata(
                field_name="ConsensusRegisterSignature", md_algorithm="sha256",
                reason=reason,
                location=location,
            ),
            signer=signer,
            stamp_style=TextStampStyle(
                stamp_text="Digitally signed by %(signer)s\nDate: %(ts)s\nReason: %(reason)s\nLocation: %(location)s\n(Click to verify digital signature)",
            ),
            new_field_spec=SigFieldSpec(
                sig_field_name="ConsensusRegisterSignature", on_page=-1,
                box=(30, 20, 500, 75), readable_field_name="Consensus Digital Signature",
            ),
        )
        pdf_signer.sign_pdf(
            writer, output=signed_out,
            appearance_text_params={
                "signer": signer_display,
                "reason": reason,
                "location": location,
            },
        )
        final_pdf = signed_out.getvalue()
    except Exception as e:
        frappe.logger("consensus").warning(f"Could not apply digital signature to register PDF: {e}")
        final_pdf = unsigned_pdf

    frappe.local.response.filename = f"Consensus-Register-{poll_name}.pdf"
    frappe.local.response.filecontent = final_pdf
    frappe.local.response.type = "download"


def publish_results(poll_name: str):
    from consensus.security.permissions import require_poll_administrator
    require_poll_administrator()
    poll = frappe.get_doc("Consensus Poll", poll_name)
    if poll.status != "Closed":
        frappe.throw("Poll results can be published only after closing.")
    frappe.db.set_value("Consensus Poll", poll.name, {
        "results_published": 1, "results_published_on": get_datetime()
    }, update_modified=False)
    return {"poll": poll.name, "published": True}


def get_public_results(poll_name: str):
    poll = frappe.db.get_value(
        "Consensus Poll", poll_name,
        ["status", "result_visibility", "results_published", "frozen_title"], as_dict=True,
    )
    if not poll:
        return {"poll": poll_name, "visible": False, "results": []}
    if poll.status not in ("Open", "Closed"):
        return {"poll": poll_name, "visible": False, "results": []}
    visible = (
        poll.result_visibility == "Immediately"
        or (poll.result_visibility == "After Closing" and poll.status == "Closed")
        or (poll.result_visibility == "Manual" and poll.results_published)
    )
    if not visible:
        return {"poll": poll_name, "visible": False, "results": []}
    options = frappe.get_all(
        "Consensus Poll Option", filters={"poll": poll_name},
        fields=["name", "frozen_label", "frozen_display_order"],
        order_by="frozen_display_order asc",
    )
    results = []
    for option in options:
        ballots = frappe.get_all(
            "Consensus Ballot", filters={"poll": poll_name, "selected_option": option.name, "superseded": 0},
            fields=["voting_weight"],
        )
        results.append({
            "option_label": option.frozen_label,
            "ballot_count": len(ballots),
            "total_weight": round(sum(float(row.voting_weight or 0) for row in ballots), 3),
        })
    return {"poll": poll_name, "visible": True, "title": poll.frozen_title, "results": results}
