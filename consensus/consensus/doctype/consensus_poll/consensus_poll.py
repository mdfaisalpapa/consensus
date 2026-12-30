import frappe
from frappe.model.document import Document


class ConsensusPoll(Document):
    """Generic poll configuration with immutable post-snapshot settings."""

    def onload(self):
        if self.snapshot_state == "Complete":
            cast_count = frappe.db.count("Consensus Participation", {"poll": self.name})
            eligible = self.eligible_voter_count or frappe.db.count("Consensus Eligibility", {"poll": self.name})
            pct = round((cast_count / eligible * 100.0), 2) if eligible else 0.0
            self.set_onload("ballots_cast_count", cast_count)
            self.set_onload("turnout_percentage", pct)
            if self.ballots_cast_count != cast_count or self.turnout_percentage != pct:
                frappe.db.set_value(
                    "Consensus Poll", self.name,
                    {"ballots_cast_count": cast_count, "turnout_percentage": pct},
                    update_modified=False,
                )
                self.ballots_cast_count = cast_count
                self.turnout_percentage = pct

    def before_insert(self):
        from consensus.providers.registry import get_configured_provider
        provider = get_configured_provider()
        self.provider_key = provider.key
        self.provider_api_version = provider.api_version

    def validate(self):
        if self.starts_at and self.ends_at and self.ends_at <= self.starts_at:
            frappe.throw("Voting end time must be later than voting start time.")
        if self.status == "Open" and self.snapshot_state != "Complete":
            frappe.throw("A poll cannot open before its eligibility snapshot is complete.")
        if not self.ballot_privacy:
            self.ballot_privacy = "Secret Ballot"
        if self.allow_vote_change and self.ballot_privacy != "Open Ballot (Roll-Call)":
            frappe.throw("Vote change is only allowed for Open Ballot (Roll-Call) polls, not Secret Ballot polls.")
        if getattr(self, "allow_eligibility_amendments", 0) and self.ballot_privacy != "Open Ballot (Roll-Call)":
            frappe.throw("Eligibility amendments are only allowed for Open Ballot (Roll-Call) polls, not Secret Ballot polls.")
        if getattr(self, "enable_signed_confirmation", 0) and self.ballot_privacy != "Open Ballot (Roll-Call)":
            frappe.throw("Signed approval confirmation is only allowed for Open Ballot (Roll-Call) polls, not Secret Ballot polls.")
        if self.poll_type and not frappe.db.get_value("Consensus Poll Type", self.poll_type, "enabled"):
            frappe.throw("Select an enabled Consensus Poll Type.")
        if self.require_otp and not frappe.get_single("Voting Integration Settings").otp_enabled:
            frappe.throw("OTP is not enabled in Voting Integration Settings.")
        if self.require_otp:
            # If none explicitly checked, default email to True
            if not any((
                getattr(self, "allow_email_auth", False),
                getattr(self, "allow_telegram_auth", False),
                getattr(self, "allow_whatsapp_auth", False),
                getattr(self, "allow_sms_auth", False),
            )):
                self.allow_email_auth = 1
        if self.allow_booth_voting:
            if not self.booth_pin_ttl_minutes or self.booth_pin_ttl_minutes < 1:
                self.booth_pin_ttl_minutes = 10
            if not self.kiosk_auto_reset_seconds or self.kiosk_auto_reset_seconds < 3:
                self.kiosk_auto_reset_seconds = 10
        original = self.get_doc_before_save()
        if original and original.snapshot_state == "Complete":
            frozen_fields = ("title", "description", "poll_type", "ballot_privacy", "allow_vote_change", "allow_eligibility_amendments", "provider_key", "provider_api_version",
                "starts_at", "ends_at", "scope_selections", "scope_selection_operator",
                "scope_conditions", "scope_conditions_operator", "rule_key", "rule_config",
                "require_otp", "allow_email_auth", "allow_telegram_auth", "telegram_bot_username",
                "allow_whatsapp_auth", "whatsapp_bot_number", "allow_sms_auth", "send_cast_confirmation",
                "polling_mode", "allow_booth_voting", "booth_pin_ttl_minutes", "enable_thermal_receipt",
                "kiosk_auto_reset_seconds", "result_visibility", "publish_anonymous_register")
            def frozen_value(document, field):
                value = document.get(field)
                if field in ("starts_at", "ends_at") and value:
                    return frappe.utils.get_datetime(value).replace(microsecond=0)
                if field == "scope_selections":
                    return tuple(
                        tuple(row.get(key) for key in (
                            "scope_type", "entity_ref", "inclusion", "parent_ref",
                            "display_label_snapshot", "hierarchy_path_snapshot",
                            "provider_key_snapshot", "provider_api_version_snapshot",
                        ))
                        for row in (value or [])
                    )
                return value

            changed = [
                field for field in frozen_fields
                if frozen_value(self, field) != frozen_value(original, field)
            ]
            if changed:
                frappe.throw("Poll configuration is frozen after eligibility snapshot completion: " + ", ".join(changed))
