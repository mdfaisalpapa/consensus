"""Signed approval confirmation service: Option A (online signature -> PNG + PDF) & Option B (blank PDF -> sign -> upload)."""
from __future__ import annotations

import base64
import io
import re
import zipfile
from xml.sax.saxutils import escape

import frappe
from frappe.utils import get_datetime, now_datetime

from consensus.security.permissions import require_poll_administrator
from consensus.services.eligibility import get_frozen_identity

DEFAULT_DECLARATION = (
    "I hereby confirm my vote recorded in this poll and express my approval of the "
    "finalized document referenced above. I authorize the association committee to "
    "attach this confirmation and my signature for official registration/filing purposes."
)

# Signature box coordinates on the generated A4 PDF (in mm from bottom-left)
# Used by both ReportLab drawing and best-effort pdf2image cropping.
SIG_BOX_LEFT_MM = 100
SIG_BOX_BOTTOM_MM = 120
SIG_BOX_WIDTH_MM = 88
SIG_BOX_HEIGHT_MM = 32
A4_WIDTH_MM = 210.0
A4_HEIGHT_MM = 297.0


def _get_voter_eligibility(poll_name: str, eligibility_name: str | None = None):
    user = frappe.session.user
    if not user or user == "Guest":
        frappe.throw("Authentication is required.", frappe.PermissionError)
    filters = {"poll": poll_name, "voter_user": user}
    if eligibility_name:
        filters["name"] = eligibility_name
    elig_name = frappe.db.get_value("Consensus Eligibility", filters, "name")
    if not elig_name:
        frappe.throw("You are not allocated to this poll.", frappe.PermissionError)
    return frappe.get_doc("Consensus Eligibility", elig_name)


def _get_active_ballot(poll_name: str, eligibility_name: str):
    active_ballot = frappe.db.get_value(
        "Consensus Participation",
        {"poll": poll_name, "eligibility": eligibility_name},
        "active_ballot",
    )
    if not active_ballot:
        return None
    return frappe.db.get_value(
        "Consensus Ballot",
        active_ballot,
        ["name", "selected_option", "selected_option_label"],
        as_dict=True,
    )


def _is_approval_vote(poll_name: str, eligibility_name: str) -> bool:
    """Return True only if the voter's active ballot is an 'Approve / In Favour / Yes' vote."""
    ballot = _get_active_ballot(poll_name, eligibility_name)
    if not ballot:
        return False
    opt_key = ""
    if ballot.selected_option:
        opt_key = (frappe.db.get_value("Consensus Poll Option", ballot.selected_option, "option_key") or "").lower()
    label = (ballot.selected_option_label or "").lower()
    text = f"{opt_key} {label}"
    if any(neg in text for neg in ("reject", "against", "abstain", "oppose")):
        return False
    return any(pos in text for pos in ("approve", "in favour", "in favor", "yes"))


def _require_approval_vote(poll_name: str, eligibility_name: str):
    if not _is_approval_vote(poll_name, eligibility_name):
        frappe.throw(
            "The signed approval confirmation form is only available to owners who have voted in favour of the bye-laws."
        )


def _get_declaration_text(poll) -> str:
    custom = (getattr(poll, "approval_declaration_text", None) or "").strip()
    return custom or DEFAULT_DECLARATION


def _extract_voter_name(eligibility) -> str:
    try:
        identity = get_frozen_identity(eligibility)
        fields = identity.get("fields", [])
        for f in fields:
            key = (f.get("key") or "").lower()
            if "name" in key and f.get("value"):
                return str(f["value"]).strip()
    except Exception:
        pass
    return frappe.db.get_value("User", eligibility.voter_user, "full_name") or eligibility.voter_user


def _clean_and_crop_signature(raw_bytes: bytes, white_threshold: int = 235) -> bytes:
    """Convert near-white background to transparent and tightly crop around the ink."""
    from PIL import Image

    img = Image.open(io.BytesIO(raw_bytes)).convert("RGBA")
    pixels = img.load()
    w, h = img.size

    # Convert near-white pixels to transparent; preserve dark/colored ink
    for y in range(h):
        for x in range(w):
            r, g, b, a = pixels[x, y]
            if a == 0:
                continue
            if r >= white_threshold and g >= white_threshold and b >= white_threshold:
                pixels[x, y] = (255, 255, 255, 0)

    bbox = img.getbbox()
    if not bbox:
        frappe.throw("No visible signature strokes were detected. Please sign clearly and try again.")

    pad = max(8, int(min(w, h) * 0.03))
    left = max(0, bbox[0] - pad)
    top = max(0, bbox[1] - pad)
    right = min(w, bbox[2] + pad)
    bottom = min(h, bbox[3] + pad)
    cropped = img.crop((left, top, right, bottom))

    # Cap max dimensions cleanly for crisp embedding & TNREGINET reuse
    max_w, max_h = 900, 350
    if cropped.width > max_w or cropped.height > max_h:
        cropped.thumbnail((max_w, max_h), Image.Resampling.LANCZOS)

    out = io.BytesIO()
    cropped.save(out, format="PNG")
    return out.getvalue()


def _decode_data_url(data_url: str) -> bytes:
    if not data_url:
        frappe.throw("Signature image data is required.")
    if "," in data_url and data_url.strip().startswith("data:"):
        data_url = data_url.split(",", 1)[1]
    try:
        return base64.b64decode(data_url)
    except Exception as exc:
        raise frappe.ValidationError("Invalid signature image data.") from exc


def _try_extract_signature_from_pdf(pdf_bytes: bytes) -> bytes | None:
    """Best-effort crop of the fixed signature box from page 1 of an uploaded PDF."""
    try:
        from pdf2image import convert_from_bytes

        pages = convert_from_bytes(pdf_bytes, dpi=200, first_page=1, last_page=1)
        if not pages:
            return None
        page = pages[0].convert("RGB")
        pw, ph = page.size

        # Convert mm box from bottom-left into pixel box from top-left
        inset = 2.0  # avoid cropping the box border itself
        x1 = int((SIG_BOX_LEFT_MM + inset) / A4_WIDTH_MM * pw)
        x2 = int((SIG_BOX_LEFT_MM + SIG_BOX_WIDTH_MM - inset) / A4_WIDTH_MM * pw)
        y2 = int((1.0 - (SIG_BOX_BOTTOM_MM + inset) / A4_HEIGHT_MM) * ph)
        y1 = int((1.0 - (SIG_BOX_BOTTOM_MM + SIG_BOX_HEIGHT_MM - inset) / A4_HEIGHT_MM) * ph)

        crop = page.crop((max(0, x1), max(0, y1), min(pw, x2), min(ph, y2)))
        buf = io.BytesIO()
        crop.save(buf, format="PNG")
        return _clean_and_crop_signature(buf.getvalue(), white_threshold=220)
    except Exception:
        return None


def _attach_private_file(doctype: str, docname: str, filename: str, content: bytes) -> str:
    f = frappe.get_doc({
        "doctype": "File",
        "file_name": filename,
        "attached_to_doctype": doctype,
        "attached_to_name": docname,
        "content": content,
        "is_private": 1,
    })
    f.save(ignore_permissions=True)
    return f.file_url


def _make_approval_pdf(poll, eligibility, signature_png: bytes | None = None, consent_on=None) -> bytes:
    """Generate a single-page A4 Approval Confirmation PDF with a fixed signature box."""
    from reportlab.lib import colors
    from reportlab.lib.enums import TA_JUSTIFY
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
    from reportlab.lib.units import mm
    from reportlab.lib.utils import ImageReader
    from reportlab.pdfgen import canvas
    from reportlab.platypus import Image, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

    settings = frappe.get_single("Voting Integration Settings")
    voter_name = _extract_voter_name(eligibility)
    declaration = _get_declaration_text(poll)
    selected_option = None
    participation = frappe.db.get_value(
        "Consensus Participation",
        {"poll": poll.name, "eligibility": eligibility.name},
        ["active_ballot", "participated_on"],
        as_dict=True,
    )
    if participation and participation.active_ballot:
        selected_option = frappe.db.get_value(
            "Consensus Ballot", participation.active_ballot, "selected_option_label"
        )

    styles = getSampleStyleSheet()
    body_style = ParagraphStyle(
        name="ApprovalBody",
        parent=styles["Normal"],
        fontSize=10.5,
        leading=15,
        alignment=TA_JUSTIFY,
    )
    small_style = ParagraphStyle(
        name="ApprovalSmall",
        parent=styles["Normal"],
        fontSize=8.5,
        leading=12,
        textColor=colors.HexColor("#475569"),
    )

    buffer = io.BytesIO()
    c = canvas.Canvas(buffer, pagesize=A4)
    page_w, page_h = A4

    # Header
    y = page_h - 18 * mm
    if settings.logo:
        try:
            logo_path = frappe.get_doc("File", {"file_url": settings.logo}).get_full_path()
            img_logo = ImageReader(logo_path)
            c.drawImage(img_logo, 22 * mm, y - 14 * mm, width=28 * mm, height=14 * mm, preserveAspectRatio=True, mask="auto")
            text_x = 54 * mm
        except Exception:
            text_x = 22 * mm
    else:
        text_x = 22 * mm

    c.setFont("Helvetica-Bold", 14)
    c.drawString(text_x, y - 4 * mm, (settings.organisation_label or "Association")[:60])
    c.setFont("Helvetica-Bold", 12)
    c.setFillColor(colors.HexColor("#0f172a"))
    c.drawString(text_x, y - 11 * mm, "OWNER APPROVAL & SIGNATURE CONFIRMATION")

    # Divider
    c.setStrokeColor(colors.HexColor("#cbd5e1"))
    c.setLineWidth(1)
    c.line(22 * mm, y - 18 * mm, page_w - 22 * mm, y - 18 * mm)

    # Details Table
    rows = [
        ["Poll Title", poll.frozen_title or poll.title],
        ["Poll Reference", poll.name],
        ["Owner / Voter Name", voter_name],
        ["Flat / Unit Reference", eligibility.context_ref or ""],
        ["Registered Email", eligibility.voter_user or ""],
    ]
    if selected_option:
        rows.append(["Recorded Vote", selected_option])
    if participation and participation.participated_on:
        rows.append(["Vote Recorded On", get_datetime(participation.participated_on).strftime("%d-%m-%Y %H:%M:%S")])

    table = Table(rows, colWidths=[48 * mm, 118 * mm])
    table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#f1f5f9")),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
        ("FONTNAME", (0, 0), (0, -1), "Helvetica-Bold"),
        ("FONTSIZE", (0, 0), (-1, -1), 9.5),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ("TOPPADDING", (0, 0), (-1, -1), 6),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
        ("LEFTPADDING", (0, 0), (-1, -1), 8),
        ("RIGHTPADDING", (0, 0), (-1, -1), 8),
    ]))
    tw, th = table.wrap(166 * mm, 120 * mm)
    table_y = y - 26 * mm - th
    table.drawOn(c, 22 * mm, table_y)

    # Declaration Heading + Body
    decl_heading_y = table_y - 12 * mm
    c.setFont("Helvetica-Bold", 11)
    c.setFillColor(colors.HexColor("#0f172a"))
    c.drawString(22 * mm, decl_heading_y, "Declaration of Approval")

    decl_para = Paragraph(escape(declaration), body_style)
    dw, dh = decl_para.wrap(166 * mm, 80 * mm)
    decl_bottom_y = decl_heading_y - 6 * mm - dh
    decl_para.drawOn(c, 22 * mm, decl_bottom_y)

    # Signature Box aligned to the right margin, neatly below the declaration text
    bx = SIG_BOX_LEFT_MM * mm
    bw = SIG_BOX_WIDTH_MM * mm
    bh = SIG_BOX_HEIGHT_MM * mm
    by = max(28 * mm, decl_bottom_y - 12 * mm - bh)

    c.setStrokeColor(colors.HexColor("#334155"))
    c.setLineWidth(1.0)
    c.rect(bx, by, bw, bh, stroke=1, fill=0)

    # Corner tick marks to aid scanning/cropping
    tick = 3 * mm
    c.setLineWidth(1.5)
    for cx, cy, dx, dy in [
        (bx, by, tick, tick),
        (bx + bw, by, -tick, tick),
        (bx, by + bh, tick, -tick),
        (bx + bw, by + bh, -tick, -tick),
    ]:
        c.line(cx, cy, cx + dx, cy)
        c.line(cx, cy, cx, cy + dy)

    if signature_png:
        sig_reader = ImageReader(io.BytesIO(signature_png))
        c.drawImage(
            sig_reader,
            bx + 3 * mm,
            by + 3 * mm,
            width=bw - 6 * mm,
            height=bh - 6 * mm,
            preserveAspectRatio=True,
            anchor="c",
            mask="auto",
        )

    c.setFont("Helvetica-Bold", 9)
    c.setFillColor(colors.HexColor("#0f172a"))
    c.drawString(bx, by - 5 * mm, f"Signature of Owner: {voter_name}")
    c.setFont("Helvetica", 8.5)
    c.setFillColor(colors.HexColor("#475569"))
    c.drawString(bx, by - 10 * mm, f"Flat / Unit: {eligibility.context_ref or ''}")
    ts_str = get_datetime(consent_on or now_datetime()).strftime("%d-%m-%Y") if signature_png else "______________________"
    c.drawString(bx, by - 15 * mm, f"Date: {ts_str}")

    c.showPage()
    c.save()
    return buffer.getvalue()


def _get_or_create_confirmation(poll, eligibility):
    existing_name = frappe.db.get_value(
        "Consensus Signed Confirmation",
        {"poll": poll.name, "eligibility": eligibility.name},
        "name",
    )
    if existing_name:
        return frappe.get_doc("Consensus Signed Confirmation", existing_name)
    doc = frappe.get_doc({
        "doctype": "Consensus Signed Confirmation",
        "poll": poll.name,
        "eligibility": eligibility.name,
        "context_ref": eligibility.context_ref,
        "voter_user": eligibility.voter_user,
        "voter_name": _extract_voter_name(eligibility),
        "submission_method": "Canvas Draw",
        "status": "Submitted",
    })
    return doc


def get_confirmation_status(poll_name: str, eligibility_name: str | None = None):
    eligibility = _get_voter_eligibility(poll_name, eligibility_name)
    poll = frappe.get_doc("Consensus Poll", poll_name)
    enabled = bool(
        poll.ballot_privacy == "Open Ballot (Roll-Call)"
        and getattr(poll, "enable_signed_confirmation", 0)
    )
    eligible_for_confirmation = enabled and _is_approval_vote(poll.name, eligibility.name)
    rec = frappe.db.get_value(
        "Consensus Signed Confirmation",
        {"poll": poll.name, "eligibility": eligibility.name},
        [
            "name", "status", "submission_method", "consent_accepted",
            "consent_accepted_on", "signature_image", "generated_approval_pdf",
            "uploaded_signed_pdf", "submitted_on", "remarks",
        ],
        as_dict=True,
    )
    has_active_submission = bool(
        rec and (rec.generated_approval_pdf or rec.uploaded_signed_pdf or rec.signature_image)
    )
    can_reset = bool(
        has_active_submission and rec.status != "Verified"
    )
    return {
        "enabled": enabled,
        "eligible_for_confirmation": eligible_for_confirmation,
        "declaration_text": _get_declaration_text(poll),
        "confirmation": rec if has_active_submission else None,
        "can_reset": can_reset,
    }


def download_blank_pdf(poll_name: str, eligibility_name: str | None = None):
    eligibility = _get_voter_eligibility(poll_name, eligibility_name)
    poll = frappe.get_doc("Consensus Poll", poll_name)
    if not getattr(poll, "enable_signed_confirmation", 0):
        frappe.throw("Signed approval confirmation is not enabled for this poll.")
    _require_approval_vote(poll.name, eligibility.name)
    pdf_bytes = _make_approval_pdf(poll, eligibility, signature_png=None)
    safe_ref = re.sub(r"[^A-Za-z0-9_-]", "_", eligibility.context_ref or eligibility.name)
    frappe.local.response.filename = f"Approval-Form-{poll.name}-{safe_ref}.pdf"
    frappe.local.response.filecontent = pdf_bytes
    frappe.local.response.type = "download"


def submit_online_signature(
    poll_name: str,
    method: str,
    consent_accepted=1,
    signature_data: str | None = None,
    eligibility_name: str | None = None,
):
    if method not in ("Canvas Draw", "Image Upload"):
        frappe.throw("Invalid signature submission method.")
    if not int(consent_accepted or 0):
        frappe.throw("Please accept the approval declaration before submitting your signature.")

    eligibility = _get_voter_eligibility(poll_name, eligibility_name)
    poll = frappe.get_doc("Consensus Poll", poll_name)
    if poll.ballot_privacy != "Open Ballot (Roll-Call)" or not getattr(poll, "enable_signed_confirmation", 0):
        frappe.throw("Signed approval confirmation is not enabled for this poll.")

    if not frappe.db.exists("Consensus Participation", {"poll": poll.name, "eligibility": eligibility.name}):
        frappe.throw("Please cast your vote first before submitting your approval confirmation.")
    _require_approval_vote(poll.name, eligibility.name)

    raw_bytes = _decode_data_url(signature_data or "")
    clean_png = _clean_and_crop_signature(raw_bytes)
    now = now_datetime()
    decl_text = _get_declaration_text(poll)

    doc = _get_or_create_confirmation(poll, eligibility)
    if doc.name and doc.status != "Rejected" and (doc.generated_approval_pdf or doc.uploaded_signed_pdf):
        frappe.throw("A signed approval confirmation has already been submitted and cannot be re-uploaded.")
    doc.submission_method = method
    doc.consent_accepted = 1
    doc.consent_text = decl_text
    doc.consent_accepted_on = now
    doc.submitted_by = frappe.session.user
    doc.submitted_on = now
    doc.status = "Submitted"
    if not doc.name:
        doc.insert(ignore_permissions=True)

    safe_ref = re.sub(r"[^A-Za-z0-9_-]", "_", eligibility.context_ref or eligibility.name)
    sig_url = _attach_private_file(
        "Consensus Signed Confirmation",
        doc.name,
        f"sig_{poll.name}_{safe_ref}.png",
        clean_png,
    )
    pdf_bytes = _make_approval_pdf(poll, eligibility, signature_png=clean_png, consent_on=now)
    pdf_url = _attach_private_file(
        "Consensus Signed Confirmation",
        doc.name,
        f"Approval-Signed-{poll.name}-{safe_ref}.pdf",
        pdf_bytes,
    )

    doc.signature_image = sig_url
    doc.generated_approval_pdf = pdf_url
    doc.save(ignore_permissions=True)

    return {
        "success": True,
        "name": doc.name,
        "status": doc.status,
        "submission_method": doc.submission_method,
        "signature_image": doc.signature_image,
        "generated_approval_pdf": doc.generated_approval_pdf,
        "uploaded_signed_pdf": doc.uploaded_signed_pdf,
    }


def upload_signed_pdf(poll_name: str, eligibility_name: str | None = None, consent_accepted=1):
    if not int(consent_accepted or 0):
        frappe.throw("Please accept the approval declaration before uploading.")

    eligibility = _get_voter_eligibility(poll_name, eligibility_name)
    poll = frappe.get_doc("Consensus Poll", poll_name)
    if poll.ballot_privacy != "Open Ballot (Roll-Call)" or not getattr(poll, "enable_signed_confirmation", 0):
        frappe.throw("Signed approval confirmation is not enabled for this poll.")

    if not frappe.db.exists("Consensus Participation", {"poll": poll.name, "eligibility": eligibility.name}):
        frappe.throw("Please cast your vote first before uploading your approval confirmation.")
    _require_approval_vote(poll.name, eligibility.name)

    upload = frappe.request.files.get("file") if getattr(frappe.request, "files", None) else None
    if not upload:
        frappe.throw("Please select a signed PDF file to upload.")

    filename = upload.filename or "signed-approval.pdf"
    if not filename.lower().endswith(".pdf"):
        frappe.throw("Only PDF files are accepted.")

    pdf_bytes = upload.read()
    if not pdf_bytes or len(pdf_bytes) > 10 * 1024 * 1024:
        frappe.throw("Uploaded PDF must be non-empty and under 10 MB.")
    if not pdf_bytes.startswith(b"%PDF"):
        frappe.throw("The uploaded file does not appear to be a valid PDF.")

    now = now_datetime()
    decl_text = _get_declaration_text(poll)

    doc = _get_or_create_confirmation(poll, eligibility)
    if doc.name and doc.status != "Rejected" and (doc.generated_approval_pdf or doc.uploaded_signed_pdf):
        frappe.throw("A signed approval confirmation has already been submitted and cannot be re-uploaded.")
    doc.submission_method = "Signed PDF Upload"
    doc.consent_accepted = 1
    doc.consent_text = decl_text
    doc.consent_accepted_on = now
    doc.submitted_by = frappe.session.user
    doc.submitted_on = now
    doc.status = "Submitted"
    if not doc.name:
        doc.insert(ignore_permissions=True)

    safe_ref = re.sub(r"[^A-Za-z0-9_-]", "_", eligibility.context_ref or eligibility.name)
    pdf_url = _attach_private_file(
        "Consensus Signed Confirmation",
        doc.name,
        f"Approval-Uploaded-{poll.name}-{safe_ref}.pdf",
        pdf_bytes,
    )
    doc.uploaded_signed_pdf = pdf_url

    # Best-effort auto-crop of the fixed signature box from page 1
    extracted = _try_extract_signature_from_pdf(pdf_bytes)
    if extracted and not doc.signature_image:
        sig_url = _attach_private_file(
            "Consensus Signed Confirmation",
            doc.name,
            f"sig_extracted_{poll.name}_{safe_ref}.png",
            extracted,
        )
        doc.signature_image = sig_url

    doc.save(ignore_permissions=True)

    return {
        "success": True,
        "name": doc.name,
        "status": doc.status,
        "submission_method": doc.submission_method,
        "signature_image": doc.signature_image,
        "generated_approval_pdf": doc.generated_approval_pdf,
        "uploaded_signed_pdf": doc.uploaded_signed_pdf,
        "signature_extracted": bool(extracted),
    }


def reset_confirmation(
    poll_name: str,
    eligibility_name: str | None = None,
    reason: str | None = None,
):
    """Reset the active uploaded signature/form so the owner can upload a fresh one.

    The previous signature image and PDFs are retained as private File attachments
    and recorded in the document Version/Comment audit log, while cleared from the
    active fields so only the latest submission is displayed to the owner/voter.
    """
    eligibility = _get_voter_eligibility(poll_name, eligibility_name)
    poll = frappe.get_doc("Consensus Poll", poll_name)
    if poll.ballot_privacy != "Open Ballot (Roll-Call)" or not getattr(poll, "enable_signed_confirmation", 0):
        frappe.throw("Signed approval confirmation is not enabled for this poll.")

    _require_approval_vote(poll.name, eligibility.name)

    existing_name = frappe.db.get_value(
        "Consensus Signed Confirmation",
        {"poll": poll.name, "eligibility": eligibility.name},
        "name",
    )
    if not existing_name:
        frappe.throw("No signed approval confirmation found to reset.")

    doc = frappe.get_doc("Consensus Signed Confirmation", existing_name)
    if doc.status == "Verified":
        frappe.throw(
            "This signed approval confirmation has been verified and cannot be reset. "
            "Please contact the committee administrator."
        )

    old_sig = doc.signature_image
    old_gen_pdf = doc.generated_approval_pdf
    old_up_pdf = doc.uploaded_signed_pdf
    if not (old_sig or old_gen_pdf or old_up_pdf):
        frappe.throw("There is no uploaded signature or form to reset.")

    old_status = doc.status
    old_method = doc.submission_method
    old_submitted_by = doc.submitted_by
    old_submitted_on = doc.submitted_on
    now = now_datetime()

    # Clear active fields so the owner can upload a fresh signature/form.
    # Old File records are intentionally kept attached for the audit log.
    doc.signature_image = None
    doc.generated_approval_pdf = None
    doc.uploaded_signed_pdf = None
    doc.consent_accepted = 0
    doc.consent_accepted_on = None
    doc.status = "Submitted"
    doc.save(ignore_permissions=True)

    log_parts = [
        f"<strong>Signed approval confirmation reset</strong> by {escape(str(frappe.session.user))} on {now}.",
        f"Previous status: {escape(str(old_status or ''))} | Method: {escape(str(old_method or ''))}",
    ]
    if old_submitted_by or old_submitted_on:
        log_parts.append(
            f"Previously submitted by {escape(str(old_submitted_by or ''))} on {escape(str(old_submitted_on or ''))}."
        )
    if old_sig:
        log_parts.append(f"Retained signature image: <code>{escape(str(old_sig))}</code>")
    if old_gen_pdf:
        log_parts.append(f"Retained generated PDF: <code>{escape(str(old_gen_pdf))}</code>")
    if old_up_pdf:
        log_parts.append(f"Retained uploaded PDF: <code>{escape(str(old_up_pdf))}</code>")
    if reason and reason.strip():
        log_parts.append(f"Reason: {escape(reason.strip())}")

    doc.add_comment("Info", "<br>".join(log_parts))

    return {
        "success": True,
        "name": doc.name,
        "status": "Pending",
    }


def download_my_confirmation_pdf(poll_name: str, eligibility_name: str | None = None, kind: str = "generated"):
    eligibility = _get_voter_eligibility(poll_name, eligibility_name)
    rec = frappe.db.get_value(
        "Consensus Signed Confirmation",
        {"poll": poll_name, "eligibility": eligibility.name},
        ["generated_approval_pdf", "uploaded_signed_pdf", "context_ref"],
        as_dict=True,
    )
    if not rec:
        frappe.throw("No signed approval confirmation found.")
    file_url = rec.uploaded_signed_pdf if kind == "uploaded" else (rec.generated_approval_pdf or rec.uploaded_signed_pdf)
    if not file_url:
        frappe.throw("Requested PDF is not available.")
    file_doc = frappe.get_doc("File", {"file_url": file_url})
    with open(file_doc.get_full_path(), "rb") as fh:
        content = fh.read()
    frappe.local.response.filename = file_doc.file_name
    frappe.local.response.filecontent = content
    frappe.local.response.type = "download"


def export_signatures_zip(poll_name: str):
    """Admin-only: download a ZIP of all clean cropped signature PNGs for a poll."""
    require_poll_administrator()
    rows = frappe.get_all(
        "Consensus Signed Confirmation",
        filters={"poll": poll_name, "signature_image": ["is", "set"]},
        fields=["name", "context_ref", "voter_name", "signature_image", "status"],
        order_by="context_ref asc",
    )
    if not rows:
        frappe.throw("No signature images found for this poll.")
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for row in rows:
            try:
                file_doc = frappe.get_doc("File", {"file_url": row.signature_image})
                with open(file_doc.get_full_path(), "rb") as fh:
                    safe_ref = re.sub(r"[^A-Za-z0-9_-]", "_", row.context_ref or row.name)
                    safe_name = re.sub(r"[^A-Za-z0-9_-]", "_", (row.voter_name or "").strip())[:40]
                    zf.writestr(f"{safe_ref}_{safe_name}.png", fh.read())
            except Exception:
                continue
    frappe.local.response.filename = f"Signatures-{poll_name}.zip"
    frappe.local.response.filecontent = buf.getvalue()
    frappe.local.response.type = "download"
