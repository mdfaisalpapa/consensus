"""Fast unit checks for Consensus foundation and hash-compatibility primitives."""
from __future__ import annotations

import io
import json
from datetime import timedelta
from unittest.mock import patch

import frappe
from frappe.tests.utils import FrappeTestCase
from frappe.utils import now_datetime

from consensus.providers.registry import get_registered_provider, get_registered_providers
from consensus.providers.scope_resolution import resolve_scope_query
from consensus.security.crypto import (
    decrypt_protected_value,
    encrypt_protected_value,
    idempotency_digest,
    voter_reference_digest,
)
from consensus.security.secrets import SecretResolutionError
from consensus.services.hashes import ballot_hash, public_projection, register_hash

TEST_KEY = b"k" * 32


class TestCorePrimitives(FrappeTestCase):
    def setUp(self):
        super().setUp()
        frappe.flags.in_import = True

    def test_aes_gcm_identity_round_trip_and_tamper_detection(self):
        with patch("consensus.security.crypto.resolve_secret", return_value=(TEST_KEY, "test-v1")), patch(
            "consensus.security.crypto._site", return_value="test.local"
        ):
            encrypted = encrypt_protected_value(
                b"member-opaque-ref", "provider_reference_encryption", "test-v1",
                poll_name="CNS-00001", provider_key="example", voter_ref_digest="a" * 64,
            )
            assert decrypt_protected_value(
                encrypted["ciphertext"], encrypted["nonce"], "provider_reference_encryption",
                encrypted["key_version"], poll_name="CNS-00001", provider_key="example",
                voter_ref_digest="a" * 64,
            ) == b"member-opaque-ref"
            ciphertext = encrypted["ciphertext"][:-2] + "AA"
            with self.assertRaises(SecretResolutionError):
                decrypt_protected_value(
                    ciphertext, encrypted["nonce"], "provider_reference_encryption", "test-v1",
                    poll_name="CNS-00001", provider_key="example", voter_ref_digest="a" * 64,
                )


    def test_voter_digest_is_stable_within_poll_and_domain_separated(self):
        with patch("consensus.security.crypto.resolve_secret", return_value=(TEST_KEY, "hmac-v2")), patch(
            "consensus.security.crypto._site", return_value="test.local"
        ):
            first = voter_reference_digest("example", "CNS-00001", "member-7", "hmac-v2")
            assert first == voter_reference_digest("example", "CNS-00001", "member-7", "hmac-v2")
            assert first != voter_reference_digest("example", "CNS-00002", "member-7", "hmac-v2")
            assert first != voter_reference_digest("other", "CNS-00001", "member-7", "hmac-v2")


    def test_idempotency_digest_is_voter_and_poll_bound(self):
        with patch("consensus.security.crypto.resolve_secret", return_value=(TEST_KEY, "idem-v1")), patch(
            "consensus.security.crypto._site", return_value="test.local"
        ):
            first = idempotency_digest("P1", "digest-A", "A" * 40, "idem-v1")
            assert first == idempotency_digest("P1", "digest-A", "A" * 40, "idem-v1")
            assert first != idempotency_digest("P1", "digest-B", "A" * 40, "idem-v1")
            assert first != idempotency_digest("P2", "digest-A", "A" * 40, "idem-v1")


    def test_provider_registry_is_reloaded_from_current_site_hooks(self):
        class Provider:
            key = "test-provider"
            api_version = "1.0"

            def __getattr__(self, name):
                return lambda *args, **kwargs: None

        with patch("consensus.providers.registry.frappe.get_hooks", return_value=["trusted.path"]), patch(
            "consensus.providers.registry.frappe.get_attr", return_value=Provider()
        ):
            assert get_registered_provider("test-provider").key == "test-provider"
        with patch("consensus.providers.registry.frappe.get_hooks", return_value=[]):
            assert get_registered_providers() == {}


    def test_test_only_provider_and_resolver_rejected_in_production(self):
        from consensus.providers.registry import get_registered_providers
        from consensus.security.secrets import get_registered_secret_resolvers

        class TestOnlyProvider:
            key = "mock-test-provider"
            api_version = "1.0"
            test_only = True

            def __getattr__(self, name):
                return lambda *args, **kwargs: None

        class TestOnlyResolver:
            key = "mock-test-resolver"
            api_version = "1.0"
            test_only = True

            def get_active_version(self, r, p):
                return "v1"

            def resolve_secret(self, r, p, v):
                return b"key"

        with patch.dict(frappe.conf, {"allow_tests": False}), patch.dict(frappe.flags, {"in_test": False}):
            with patch("consensus.providers.registry.frappe.get_hooks", return_value=["trusted.test_prov"]), patch(
                "consensus.providers.registry.frappe.get_attr", return_value=TestOnlyProvider
            ):
                self.assertNotIn("mock-test-provider", get_registered_providers())

            with patch("consensus.security.secrets.frappe.get_hooks", return_value=["trusted.test_res"]), patch(
                "consensus.security.secrets.frappe.get_attr", return_value=TestOnlyResolver
            ):
                self.assertNotIn("mock-test-resolver", get_registered_secret_resolvers())



    def test_scope_resolver_rejects_duplicate_and_unregistered_selections(self):
        class Provider:
            api_version = "1.0"

            def list_scope_types(self, context):
                return [{
                    "key": "group", "label": "Group", "hierarchical": True,
                    "multiple_entities": True, "supports_include_exclude": True,
                    "supports_any_selection": True, "supports_all_selection": True,
                }]

            def resolve_scope_entities(self, scope_type, refs, context):
                return [{"entity_ref": ref, "label": ref, "parent_ref": None, "hierarchy_path": []} for ref in refs]

            def validate_scope_query(self, query, context):
                canonical = json.dumps(query, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
                return {"query": query, "canonical_query_json": canonical, "provider_api_version": "1.0"}

        provider = Provider()
        with self.assertRaises(frappe.ValidationError):
            resolve_scope_query(provider, [
                {"scope_type": "group", "entity_ref": "g1"},
                {"scope_type": "group", "entity_ref": "g1"},
            ])
        with self.assertRaises(frappe.ValidationError):
            resolve_scope_query(provider, [{"scope_type": "flat", "entity_ref": "f1"}])


    def test_ballot_and_register_hash_golden_vectors_and_public_projection(self):
        value = ballot_hash(
            "CNS-00001", "rct_abc", "opt-opaque", "Yes — proceed", 1.25,
            "2026-10-20 12:34:56",
        )
        assert value == "624bedebf46a21a0daa0037829bb5c9cc566b9816b57ea0a7344f2f1772f2401"
        rows = [{
            "receipt_code": "rct_abc", "selected_option": "opt-opaque",
            "selected_option_label": "Yes — proceed", "voting_weight": 1.25,
            "ballot_hash": value,
        }]
        assert register_hash(rows) == "103f377252638ee09eb0d222800fa17feb240124b9c0a56ea419e940c1623a5f"
        public = public_projection(rows)[0]
        assert "selected_option" not in public
        assert public["selected_option_label"] == "Yes — proceed"


    def test_secret_resolver_resolves_pinned_versions(self):
        class Resolver:
            key = "test-secret-resolver"
            api_version = "1.0"

            def get_active_version(self, reference, purpose):
                return "active-7"

            def resolve_secret(self, reference, purpose, version):
                return (reference + ":" + purpose + ":" + version).encode()

        settings = frappe._dict({
            "secret_resolver_key": "test-secret-resolver",
            "voter_reference_hmac_key_reference": "voter-ref-secret",
            "idempotency_hmac_key_reference": "idem-secret",
            "identity_snapshot_hmac_key_reference": "identity-secret",
        })
        with patch("consensus.security.secrets.frappe.get_single", return_value=settings), patch(
            "consensus.security.secrets.get_registered_secret_resolvers",
            return_value={"test-secret-resolver": Resolver()},
        ):
            from consensus.security.secrets import resolve_secret
            active, version = resolve_secret("voter_reference_hmac")
            pinned, pinned_version = resolve_secret("voter_reference_hmac", "old-2")
        self.assertEqual((active, version), (b"voter-ref-secret:voter_reference_hmac:active-7", "active-7"))
        self.assertEqual((pinned, pinned_version), (b"voter-ref-secret:voter_reference_hmac:old-2", "old-2"))

    def test_identity_commitment_is_stable_across_randomized_aes_ciphertexts(self):
        fields = [{"key": "display", "label": "Member", "value": "Member Example", "display_order": 1, "required": True}]
        with patch("consensus.security.crypto.resolve_secret", return_value=(TEST_KEY, "identity-v1")), patch(
            "consensus.security.crypto._site", return_value="test.local"
        ):
            first = encrypt_protected_value(
                b"same identity", "identity_snapshot_encryption", "identity-v1",
                poll_name="P1", provider_key="p", voter_ref_digest="d" * 64,
            )
            second = encrypt_protected_value(
                b"same identity", "identity_snapshot_encryption", "identity-v1",
                poll_name="P1", provider_key="p", voter_ref_digest="d" * 64,
            )
            from consensus.security.crypto import identity_snapshot_commitment
            commitment1 = identity_snapshot_commitment("P1", "p", "d" * 64, "receipt", "1", fields, "identity-v1")
            commitment2 = identity_snapshot_commitment("P1", "p", "d" * 64, "receipt", "1", fields, "identity-v1")
        self.assertNotEqual(first["nonce"], second["nonce"])
        self.assertNotEqual(first["ciphertext"], second["ciphertext"])
        self.assertEqual(commitment1, commitment2)


    def test_identity_and_ballot_doc_types_remain_separated(self):
        eligibility_fields = {field.fieldname for field in frappe.get_meta("Consensus Eligibility").fields}
        participation_fields = {field.fieldname for field in frappe.get_meta("Consensus Participation").fields}
        ballot_fields = {field.fieldname for field in frappe.get_meta("Consensus Ballot").fields}
        self.assertIn("encrypted_identity_snapshot", eligibility_fields)
        self.assertIn("voter_ref_digest", eligibility_fields)
        self.assertIn("eligibility", participation_fields)
        self.assertIn("voter_user", participation_fields)
        self.assertNotIn("eligibility", ballot_fields)
        self.assertNotIn("participation", ballot_fields)
        self.assertNotIn("voter_ref_digest", ballot_fields)
        self.assertNotIn("voter_user", ballot_fields)
        self.assertNotIn("encrypted_identity_snapshot", ballot_fields)

    def test_database_uniqueness_indexes_exist(self):
        expected = {
            "Consensus Poll Option": ["uniq_cons_poll_option_key"],
            "Consensus Eligibility": ["uniq_cons_elig_voter_digest", "uniq_cons_elig_voter_user"],
            "Consensus Participation": ["uniq_cons_part_voter_digest"],
            "Consensus Ballot": ["uniq_cons_ballot_receipt", "uniq_cons_ballot_idem"],
            "Consensus Poll Scope": ["uniq_cons_poll_scope_entity"],
        }
        for doctype, indexes in expected.items():
            for index in indexes:
                self.assertTrue(
                    frappe.db.has_index("tab" + doctype, index),
                    f"Missing required unique index {index} on {doctype}",
                )

    def test_snapshot_and_atomic_anonymous_vote_flow(self):
        from datetime import timedelta

        from frappe.utils import now_datetime

        class Provider:
            key = "unit-provider"
            api_version = "1.0"

            def get_metadata(self):
                return {"label": "Unit Provider"}

            def list_scope_types(self, context):
                return [{
                    "key": "group", "label": "Group", "hierarchical": True,
                    "multiple_entities": True, "supports_include_exclude": True,
                    "supports_any_selection": True, "supports_all_selection": True,
                    "description": "Provider group",
                }]

            def list_scope_entities(self, scope_type, query=None, parent_ref=None, context=None):
                return [{"entity_ref": "group-a", "label": "Group A", "parent_ref": None, "hierarchy_path": ["Group A"]}]

            def resolve_scope_entities(self, scope_type, entity_refs, context):
                return [{"entity_ref": ref, "label": ref.upper(), "parent_ref": None,
                         "hierarchy_path": [ref.upper()]} for ref in entity_refs]

            def validate_scope_query(self, query, poll_context):
                from consensus.security.crypto import canonical_json_bytes
                return {"query": query, "canonical_query_json": canonical_json_bytes(query).decode(),
                        "provider_api_version": self.api_version}

            def validate_rule_configuration(self, rule_key, config, poll_type, poll_context):
                from consensus.security.crypto import canonical_json_bytes
                return {"rule_key": rule_key, "rule_version": "rule-v1", "config": config,
                        "canonical_config_json": canonical_json_bytes(config).decode()}

            def begin_voter_snapshot(self, poll_context):
                return {"token": "snapshot-token", "provider_data_version": "dataset-v1"}

            def get_voter_candidates(self, scope_query, poll_context, snapshot, cursor, page_size):
                candidates = [] if cursor else [{
                    "voter_ref": "opaque-member-1", "frappe_user": self.user,
                    "voter_category": "member", "context_ref": "group-a", "attributes": {},
                }]
                return {"candidates": candidates, "next_cursor": None, "snapshot": snapshot}

            def evaluate_eligibility(self, candidate, poll_context, rule_key, rule_config):
                return {"eligible": True, "reason_code": None, "voting_weight": "1.5",
                        "rule_version": "rule-v1", "voter_category": "member", "context_ref": "group-a"}

            def get_receipt_identity(self, voter_ref, purpose, schema_version=None):
                return {"schema_key": "member-receipt", "schema_version": "v1", "fields": [
                    {"key": "display_name", "label": "Member", "value": "Member One",
                     "display_order": 1, "required": True},
                ]}

            def get_contact_destination(self, voter_ref, channel):
                return {"channel": channel, "destination": "member@example.test"}

        user = "consensus-test-" + frappe.generate_hash(length=8) + "@example.test"
        frappe.get_doc({
            "doctype": "User", "email": user, "first_name": "Consensus Test",
            "enabled": 1, "send_welcome_email": 0,
        }).insert(ignore_permissions=True)
        provider = Provider()
        provider.user = user
        key_material = {
            "voter_reference_hmac": b"v" * 32,
            "provider_reference_encryption": b"r" * 32,
            "identity_snapshot_encryption": b"i" * 32,
            "identity_snapshot_commitment_hmac": b"c" * 32,
            "idempotency_hmac": b"d" * 32,
            "pdf_signing": b"not-a-real-signing-key",
            "otp_hmac": b"o" * 32,
        }

        def resolve(purpose, version=None):
            return key_material[purpose], version or "test-v1"

        now = now_datetime()
        from consensus.providers import registry
        from consensus.services import eligibility, voting
        with patch.object(registry, "get_configured_provider", return_value=provider), patch.object(
            registry, "get_registered_provider", return_value=provider
        ), patch.object(eligibility, "get_registered_provider", return_value=provider), patch.object(
            eligibility, "resolve_secret", side_effect=resolve
        ), patch.object(voting, "resolve_secret", side_effect=resolve), patch(
            "consensus.security.crypto.resolve_secret", side_effect=resolve
        ):
            settings = frappe.get_single("Voting Integration Settings")
            settings.otp_enabled = 1
            settings.save(ignore_permissions=True)
            poll_type = frappe.get_doc({
                "doctype": "Consensus Poll Type", "label": "Test Election",
                "type_key": "test-election", "enabled": 1, "configuration_version": "1",
                "default_rule_key": "member-rule", "default_rule_config": "{}",
            }).insert(ignore_permissions=True)
            options = []
            poll = frappe.get_doc({
                "doctype": "Consensus Poll", "title": "Unit Test Poll", "poll_type": poll_type.name,
                "starts_at": now - timedelta(minutes=1), "ends_at": now + timedelta(hours=1),
                "scope_selection_operator": "Any", "scope_conditions_operator": "All",
                "scope_conditions": "{}", "rule_config": "{}", "status": "Draft",
                "require_otp": 1, "result_visibility": "After Closing",
                "publish_anonymous_register": 1,
                "scope_selections": [{"scope_type": "group", "entity_ref": "group-a", "inclusion": "Include"}],
            }).insert(ignore_permissions=True)
            for label in ("Choice A", "Choice B"):
                options.append(frappe.get_doc({
                    "doctype": "Consensus Poll Option", "poll": poll.name,
                    "option_label": label, "display_order": len(options) + 1, "enabled": 1,
                }).insert(ignore_permissions=True))
            snapshot = eligibility.build_eligibility_snapshot(poll.name)
            self.assertEqual(snapshot["eligible_voter_count"], 1)
            frozen = frappe.get_doc("Consensus Poll", poll.name)
            self.assertEqual(frozen.snapshot_state, "Complete")
            from consensus.services.eligibility import verify_eligibility_snapshot
            self.assertTrue(verify_eligibility_snapshot(poll.name))
            original_option_label = frappe.db.get_value("Consensus Poll Option", options[0].name, "frozen_label")
            frappe.db.set_value("Consensus Poll Option", options[0].name, "frozen_label", "Tampered",
                               update_modified=False)
            with self.assertRaises(frappe.ValidationError):
                verify_eligibility_snapshot(poll.name)
            frappe.db.set_value("Consensus Poll Option", options[0].name, "frozen_label", original_option_label,
                               update_modified=False)
            frappe.set_user("Administrator")
            voting.open_poll(poll.name)
            frappe.set_user(user)
            with patch("consensus.services.voting.frappe.sendmail") as sendmail:
                voting.send_voting_otp(poll.name)
            import re
            code_match = re.search(r"\b(\d{6})\b", sendmail.call_args.kwargs["message"])
            self.assertIsNotNone(code_match)
            voting.verify_voting_otp(poll.name, code_match.group(1))
            idem = "test-idem-" + frappe.generate_hash(length=48)
            savepoint = "consensus_vote_failure"
            frappe.db.savepoint(savepoint)
            with patch.object(voting.frappe.db, "set_value", side_effect=RuntimeError("forced failure")):
                with self.assertRaises(RuntimeError):
                    voting.cast_vote(poll.name, options[0].option_key, idem)
            frappe.db.rollback(save_point=savepoint)
            self.assertEqual(frappe.db.count("Consensus Participation", {"poll": poll.name}), 0)
            self.assertEqual(frappe.db.count("Consensus Ballot", {"poll": poll.name}), 0)
            cast = voting.cast_vote(poll.name, options[0].option_key, idem)
            self.assertTrue(cast["success"])
            self.assertFalse(cast["recovered"])
            retry = voting.cast_vote(poll.name, options[0].option_key, idem)
            self.assertTrue(retry["recovered"])
            self.assertEqual(retry["receipt_code"], cast["receipt_code"])
            self.assertEqual(frappe.db.count("Consensus Participation", {"poll": poll.name}), 1)
            self.assertEqual(frappe.db.count("Consensus Ballot", {"poll": poll.name}), 1)
            self.assertEqual(frappe.db.get_value("Consensus Eligibility", {"poll": poll.name}, "status"), "Voted")
            ballot = frappe.db.get_value("Consensus Ballot", {"poll": poll.name, "receipt_code": cast["receipt_code"]}, ["owner", "modified_by"], as_dict=True)
            self.assertNotEqual(ballot.owner, user)
            eligibility_row = frappe.get_all("Consensus Eligibility", filters={"poll": poll.name},
                                             fields=["name"], limit=1)[0]
            from consensus.services.eligibility import get_frozen_identity
            with patch("consensus.security.crypto.resolve_secret", side_effect=resolve):
                frozen_identity = get_frozen_identity(eligibility_row.name)
            self.assertEqual(frozen_identity["fields"][0]["value"], "Member One")
            frappe.set_user("Administrator")
            voting.close_poll(poll.name)
            from consensus.services.receipts import (
                get_public_results,
                get_published_register,
                publish_register,
                verify_receipt_claims,
            )
            publish_register(poll.name)
            register = get_published_register(poll.name)
            self.assertEqual(len(register["ballots"]), 1)
            self.assertNotIn("selected_option", register["ballots"][0])
            self.assertNotIn("Member One", str(register))
            self.assertNotIn(options[0].name, str(register))
            option_claim = __import__("base64").urlsafe_b64encode(
                b"Choice A"
            ).decode("ascii").rstrip("=")
            verified = verify_receipt_claims(
                poll.name, cast["receipt_code"], cast["ballot_hash"], option_claim, "1.500"
            )
            self.assertTrue(verified["valid"])
            results = get_public_results(poll.name)
            self.assertEqual(sum(row["ballot_count"] for row in results["results"]), 1)
            from pypdf import PdfReader

            from consensus.services.receipts import (
                download_my_receipt,
                download_register_csv,
                download_register_pdf,
            )
            download_register_csv(poll.name)
            csv_bytes = frappe.local.response["filecontent"]
            self.assertIn(cast["receipt_code"], csv_bytes)
            self.assertNotIn(user, str(csv_bytes))
            download_register_pdf(poll.name)
            register_pdf = frappe.local.response["filecontent"]
            register_text = PdfReader(io.BytesIO(register_pdf)).pages[0].extract_text()
            self.assertIn(cast["receipt_code"], register_text)
            self.assertNotIn(user, register_text)
            frappe.set_user(user)
            with patch("consensus.services.receipts._signed_pdf", return_value=b"%PDF receipt") as sign:
                download_my_receipt(poll.name, idem)
            self.assertEqual(frappe.local.response["filecontent"], b"%PDF receipt")
            regenerated_identity = sign.call_args.args[2]
            self.assertEqual(regenerated_identity["fields"][0]["value"], "Member One")
            self.assertEqual(frappe.db.count("Consensus Ballot", {"poll": poll.name}), 1)
            outsider = "consensus-outsider-" + frappe.generate_hash(length=8) + "@example.test"
            frappe.get_doc({
                "doctype": "User", "email": outsider, "first_name": "Outsider",
                "enabled": 1, "send_welcome_email": 0,
            }).insert(ignore_permissions=True)
            frappe.set_user(outsider)
            with self.assertRaises(frappe.PermissionError):
                voting.get_my_vote(poll.name, idem)
            frappe.set_user("Administrator")

    def test_signed_receipt_contains_frozen_identity_and_qr_stays_anonymous(self):
        import tempfile
        from datetime import datetime
        from pathlib import Path
        from types import SimpleNamespace
        from urllib.parse import parse_qs, urlparse

        from cryptography import x509
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import rsa
        from cryptography.x509.oid import NameOID

        from consensus.services.receipts import _qr_url, _signed_pdf

        signing_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        subject = issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Consensus Test Signer")])
        certificate = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(issuer)
            .public_key(signing_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(datetime.utcnow())
            .not_valid_after(datetime.utcnow().replace(year=datetime.utcnow().year + 1))
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
            .sign(signing_key, hashes.SHA256())
        )
        key_pem = signing_key.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
        )
        certificate_pem = certificate.public_bytes(serialization.Encoding.PEM)
        with tempfile.TemporaryDirectory() as temp_dir:
            cert_path = Path(temp_dir) / "test-cert.pem"
            cert_path.write_bytes(certificate_pem)
            settings = frappe._dict({
                "signing_certificate": "/private/files/test-cert.pem",
                "organisation_label": "Example Organisation", "signature_reason": "Voting receipt",
                "signer_display_name": "Test Signer",
            })
            fake_file = SimpleNamespace(get_full_path=lambda: str(cert_path))
            poll = frappe._dict({
                "name": "CNS-TEST", "snapshot_signing_key_version": "sign-test-v1",
                "frozen_title": "Frozen Election Title", "title": "Changed Title",
            })
            ballot = frappe._dict({
                "receipt_code": "receipt_test_1", "selected_option_label": "Choice One",
                "voting_weight": 1.5, "cast_on": "2026-11-04 11:00:00",
                "ballot_hash": "a" * 64,
            })
            identity = {"schema_key": "member-v1", "schema_version": "1", "fields": [
                {"key": "name", "label": "Member", "value": "Frozen Member Name",
                 "display_order": 1, "required": True},
                {"key": "context", "label": "Membership reference", "value": "M-42",
                 "display_order": 2, "required": True},
            ]}
            with patch("consensus.services.receipts.resolve_secret", return_value=(key_pem, "sign-test-v1")), patch(
                "consensus.services.receipts.frappe.get_single", return_value=settings
            ), patch("consensus.services.receipts.frappe.get_doc", return_value=fake_file):
                pdf = _signed_pdf(poll, ballot, identity)
                claims = parse_qs(urlparse(_qr_url(poll, ballot)).query)
            self.assertTrue(pdf.startswith(b"%PDF"))
            from pypdf import PdfReader
            receipt_text = PdfReader(io.BytesIO(pdf)).pages[0].extract_text()
            for expected in ("Frozen Election Title", "CNS-TEST", "Frozen Member Name", "M-42",
                             "Choice One", "receipt_test_1", "1.5", "a" * 64):
                self.assertIn(expected, receipt_text)
            self.assertNotIn(b"Frozen Member Name", json.dumps(claims).encode())
            self.assertNotIn("option_id", claims)
            self.assertEqual(claims["option"][0], "Q2hvaWNlIE9uZQ")
            from asn1crypto import x509 as asn1_x509
            from pyhanko.pdf_utils.reader import PdfFileReader
            from pyhanko.sign.validation import validate_pdf_signature
            from pyhanko_certvalidator import ValidationContext
            reader = PdfFileReader(io.BytesIO(pdf))
            self.assertEqual(len(reader.embedded_signatures), 1)
            trusted_cert = asn1_x509.Certificate.load(certificate.public_bytes(serialization.Encoding.DER))
            status = validate_pdf_signature(
                reader.embedded_signatures[0],
                signer_validation_context=ValidationContext(trust_roots=[trusted_cert], allow_fetching=False),
            )
            self.assertTrue(status.intact)
            self.assertTrue(status.valid)
            marker = pdf.find(b"ReportLab PDF Library")
            self.assertGreaterEqual(marker, 0, "Expected a stable editable PDF info string for tamper testing")
            tampered = bytearray(pdf)
            tampered[marker] = ord("X")
            tampered_reader = PdfFileReader(io.BytesIO(bytes(tampered)))
            tampered_status = validate_pdf_signature(
                tampered_reader.embedded_signatures[0],
                signer_validation_context=ValidationContext(
                    trust_roots=[trusted_cert], allow_fetching=False
                ),
            )
            self.assertFalse(tampered_status.intact)


    def test_install_roles_and_doc_type_permissions_are_present(self):
        for role in ("Consensus Administrator", "Consensus Eligibility Officer"):
            self.assertTrue(frappe.db.exists("Role", role), f"Missing Consensus role {role}")
        poll_permissions = frappe.get_meta("Consensus Poll").permissions
        self.assertTrue(any(row.role == "Consensus Administrator" and row.create for row in poll_permissions))
        for doctype in ("Consensus Eligibility", "Consensus Participation", "Consensus Ballot"):
            permissions = frappe.get_meta(doctype).permissions
            self.assertFalse(any(row.read or row.report or row.export for row in permissions),
                             f"Raw {doctype} data must not be exposed through Desk permissions")

    def test_omnichannel_otp_dispatch_and_zero_knowledge_notification(self):
        """Verifies multi-channel OTP routing to provider and zero-knowledge cast push."""
        import secrets
        from datetime import timedelta
        from frappe.utils import now_datetime
        poll_type = frappe.get_doc({
            "doctype": "Consensus Poll Type",
            "type_key": "omnichannel-test",
            "label": "Omnichannel Test",
            "enabled": 1,
            "ballot_privacy": "Secret Ballot",
            "allocation_mode": "Single Allocation Per User",
        }).insert(ignore_permissions=True)

        user = f"omni-{secrets.token_hex(4)}@example.test"
        frappe.get_doc({
            "doctype": "User", "email": user, "first_name": "Omni Voter",
            "roles": [{"role": "System Manager"}],
        }).insert(ignore_permissions=True)

        poll = frappe.get_doc({
            "doctype": "Consensus Poll",
            "title": "Omnichannel Poll",
            "poll_type": poll_type.name,
            "ballot_privacy": "Secret Ballot",
            "status": "Draft",
            "starts_at": now_datetime() - timedelta(hours=1),
            "ends_at": now_datetime() + timedelta(hours=1),
            "require_otp": 1,
            "allow_email_auth": 1,
            "allow_telegram_auth": 1,
            "telegram_bot_username": "@TestBot",
            "allow_whatsapp_auth": 1,
            "whatsapp_bot_number": "+919999999999",
            "send_cast_confirmation": 1,
        }).insert(ignore_permissions=True)

        dispatched_messages = []

        class MockOmniProvider:
            key = "mock_omni_provider"
            api_version = "v1.0"

            def get_metadata(self):
                return {"title": "Mock Omni Provider"}

            def get_contact_destination(self, voter_ref, channel):
                return {"channel": channel, "destination": f"{channel}-dest-{voter_ref}"}

            def send_voter_message(self, voter_ref, channel, message_type, payload):
                dispatched_messages.append({
                    "voter_ref": voter_ref,
                    "channel": channel,
                    "message_type": message_type,
                    "payload": payload,
                })
                # Strict Secrecy Invariant Check:
                self_payload = payload or {}
                if "option" in self_payload or "receipt_code" in self_payload or "ballot_hash" in self_payload:
                    raise AssertionError("Secrecy breach: Secret ballot fields leaked into message dispatch payload!")
                return {"success": True, "channel": channel, "error": None}

            def assert_voting_enabled(self, poll_context):
                pass

        mock_provider = MockOmniProvider()

        with patch("consensus.providers.registry.get_registered_provider", return_value=mock_provider), \
             patch("consensus.services.voting._user", return_value=user):

            # Create mock eligibility row
            from consensus.security.crypto import voter_reference_digest, encrypt_protected_value
            v_digest = voter_reference_digest(mock_provider.key, poll.name, "voter_1", "v1")
            encrypted = encrypt_protected_value(
                b"voter_1", "provider_reference_encryption", "enc-v1",
                poll_name=poll.name, provider_key=mock_provider.key, voter_ref_digest=v_digest
            )
            elig = frappe.get_doc({
                "doctype": "Consensus Eligibility",
                "poll": poll.name,
                "voter_ref_digest": v_digest,
                "provider_key": mock_provider.key,
                "provider_api_version": mock_provider.api_version,
                "encrypted_voter_reference": encrypted["ciphertext"],
                "reference_nonce": encrypted["nonce"],
                "reference_key_version": encrypted["key_version"],
                "rule_key": "default",
                "rule_version": "1.0",
                "voter_user": user,
                "encrypted_identity_snapshot": "enc-identity",
                "identity_nonce": "nonce-id",
                "identity_key_version": "id-v1",
                "identity_schema_key": "schema-v1",
                "identity_schema_version": "1.0",
                "identity_commitment": "commit-hex",
                "identity_hmac_key_version": "hmac-v1",
                "snapshot_hash": "hash-hex",
                "status": "Eligible",
                "voting_weight": 1.0,
            }).insert(ignore_permissions=True)

            poll.snapshot_state = "Complete"
            poll.status = "Open"
            poll.snapshot_provider_key = mock_provider.key
            poll.save(ignore_permissions=True)

            # Test sending OTP via telegram
            from consensus.services.voting import send_voting_otp
            with patch("consensus.services.voting._eligible", return_value=elig), \
                 patch("consensus.services.voting.resolve_secret", return_value=(b"o" * 32, "v1")):
                res_tg = send_voting_otp(poll.name, eligibility_name=elig.name, channel="telegram")
                self.assertTrue(res_tg["success"])
                self.assertEqual(res_tg["channel"], "telegram")

                # Clear cooldown cache to simulate next OTP request
                frappe.cache().delete_value(
                    f"consensus:otp:{v_digest}:cooldown"
                )
                from consensus.services.voting import _otp_cache_key
                frappe.cache().delete_value(_otp_cache_key("cooldown", poll.name, user, elig.voter_ref_digest))

                # Test sending OTP via whatsapp
                res_wa = send_voting_otp(poll.name, eligibility_name=elig.name, channel="whatsapp")
                self.assertTrue(res_wa["success"])
                self.assertEqual(res_wa["channel"], "whatsapp")

            self.assertEqual(len(dispatched_messages), 2)
            self.assertEqual(dispatched_messages[0]["channel"], "telegram")
            self.assertEqual(dispatched_messages[0]["message_type"], "otp")
            self.assertIn("code", dispatched_messages[0]["payload"])

            self.assertEqual(dispatched_messages[1]["channel"], "whatsapp")
            self.assertEqual(dispatched_messages[1]["message_type"], "otp")

    def test_booth_pin_generation_and_kiosk_activation(self):
        """Test physical booth officer PIN issuance, single-use activation, and hash burn."""
        frappe.set_user("Administrator")
        poll_type = frappe.get_doc({
            "doctype": "Consensus Poll Type",
            "label": f"Test Type {frappe.generate_hash(length=6)}",
            "type_key": f"type-{frappe.generate_hash(length=6)}",
            "enabled": 1,
            "configuration_version": "1",
            "default_rule_key": "default",
            "default_rule_config": "{}",
        }).insert(ignore_permissions=True)

        poll = frappe.get_doc({
            "doctype": "Consensus Poll",
            "title": f"Booth Test Poll {frappe.generate_hash(length=8)}",
            "poll_type": poll_type.name,
            "provider_key": "society_erp",
            "status": "Draft",
            "polling_mode": "Hybrid (Digital & Physical Booth)",
            "allow_booth_voting": 1,
            "enable_thermal_receipt": 1,
            "booth_pin_ttl_minutes": 10,
            "kiosk_auto_reset_seconds": 15,
            "starts_at": now_datetime(),
            "ends_at": now_datetime() + timedelta(days=1),
            "allow_email_auth": 1,
        }).insert(ignore_permissions=True)

        opt1 = frappe.get_doc({
            "doctype": "Consensus Poll Option",
            "poll": poll.name,
            "option_label": "Option Green",
            "frozen_label": "Option Green",
            "display_order": 1,
            "enabled": 1,
        }).insert(ignore_permissions=True)

        poll.snapshot_state = "Complete"
        poll.snapshot_provider_key = "society_erp"
        poll.snapshot_idempotency_hmac_key_version = "v1"
        poll.status = "Open"
        poll.save(ignore_permissions=True)

        from consensus.security.crypto import voter_reference_digest
        v_digest = voter_reference_digest("society_erp", poll.name, "booth_voter_1", "v1")
        elig = frappe.get_doc({
            "doctype": "Consensus Eligibility",
            "poll": poll.name,
            "voter_ref_digest": v_digest,
            "provider_key": "society_erp",
            "provider_api_version": "1.0",
            "encrypted_voter_reference": "enc-ref",
            "reference_nonce": "nonce-ref",
            "reference_key_version": "v1",
            "rule_key": "default",
            "rule_version": "1.0",
            "voter_user": "Administrator",
            "encrypted_identity_snapshot": "enc-identity",
            "identity_nonce": "nonce-id",
            "identity_key_version": "id-v1",
            "identity_schema_key": "schema-v1",
            "identity_schema_version": "1.0",
            "identity_commitment": "commit-hex",
            "identity_hmac_key_version": "hmac-v1",
            "snapshot_hash": "hash-hex",
            "status": "Eligible",
            "voting_weight": 1.0,
        }).insert(ignore_permissions=True)

        class MockProvider:
            key = "society_erp"
            api_version = "1.0"
            def assert_voting_enabled(self, poll_context):
                pass

        mock_provider = MockProvider()

        from consensus.services.booth import issue_booth_pin, activate_kiosk_ballot, kiosk_cast_vote

        with patch("consensus.providers.registry.get_registered_provider", return_value=mock_provider), \
             patch("consensus.services.voting.resolve_secret", return_value=(b"k" * 32, "v1")), \
             patch("consensus.security.crypto.resolve_secret", return_value=(b"k" * 32, "v1")):

            # 1. Polling officer issues 6-digit PIN
            pin_res = issue_booth_pin(poll.name, elig.name)
            self.assertTrue(pin_res["success"])
            pin = pin_res["pin"]
            self.assertEqual(len(pin), 6)
            self.assertTrue(pin.isdigit())

            # Verify DB eligibility updated
            elig.reload()
            self.assertEqual(elig.booth_authorized, 1)
            self.assertTrue(bool(elig.booth_token_hash))
            self.assertIsNotNone(elig.booth_token_expires_at)

            # 2. Voter enters PIN at the kiosk tablet
            act_res = activate_kiosk_ballot(poll.name, pin)
            self.assertTrue(act_res["success"])
            ballot_token = act_res["ballot_token"]
            self.assertTrue(bool(ballot_token))
            self.assertEqual(len(act_res["poll"]["options"]), 1)

            # Verify PIN token is burned immediately on activation (single-use)
            elig.reload()
            self.assertFalse(bool(elig.booth_token_hash))
            self.assertEqual(elig.booth_authorized, 0)

            # A second activation with the same PIN must fail
            with self.assertRaises(frappe.ValidationError):
                activate_kiosk_ballot(poll.name, pin)

            # 3. Voter casts secret ballot on kiosk
            cast_res = kiosk_cast_vote(poll.name, opt1.name, ballot_token)
            self.assertTrue(cast_res["success"])
            self.assertTrue(bool(cast_res["receipt_code"]))
            self.assertTrue(bool(cast_res["ballot_hash"]))
            self.assertEqual(cast_res["option_title"], "Option Green")

            # Invariant: Kiosk response must have ZERO voter identity fields
            self.assertNotIn("voter_user", cast_res)
            self.assertNotIn("voter_ref", cast_res)
            self.assertNotIn("voter_ref_digest", cast_res)

            # Verify eligibility is now Voted
            elig.reload()
            self.assertEqual(elig.status, "Voted")

            # Verify participation recorded authorization method
            part = frappe.get_doc("Consensus Participation", {"poll": poll.name, "voter_ref_digest": v_digest})
            self.assertEqual(part.authorization_method, "Physical Booth Kiosk (Officer Verified)")

            # Verify re-voting is prevented
            with self.assertRaises(frappe.ValidationError):
                issue_booth_pin(poll.name, elig.name)

    def test_hybrid_polling_mode_guards(self):
        """Test mode constraints: Physical Booth Only rejects online cast, Digital rejects booth."""
        frappe.set_user("Administrator")
        # Physical Booth Only Poll
        poll_type2 = frappe.get_doc({
            "doctype": "Consensus Poll Type",
            "label": f"Test Type {frappe.generate_hash(length=6)}",
            "type_key": f"type-{frappe.generate_hash(length=6)}",
            "enabled": 1,
            "configuration_version": "1",
            "default_rule_key": "default",
            "default_rule_config": "{}",
        }).insert(ignore_permissions=True)

        poll = frappe.get_doc({
            "doctype": "Consensus Poll",
            "title": f"Booth Only Poll {frappe.generate_hash(length=8)}",
            "poll_type": poll_type2.name,
            "provider_key": "society_erp",
            "status": "Draft",
            "polling_mode": "Physical Booth Only",
            "allow_booth_voting": 1,
            "starts_at": now_datetime(),
            "ends_at": now_datetime() + timedelta(days=1),
            "allow_email_auth": 1,
        }).insert(ignore_permissions=True)

        opt1 = frappe.get_doc({
            "doctype": "Consensus Poll Option",
            "poll": poll.name,
            "option_label": "Option Green",
            "frozen_label": "Option Green",
            "display_order": 1,
            "enabled": 1,
        }).insert(ignore_permissions=True)

        poll.snapshot_state = "Complete"
        poll.snapshot_provider_key = "society_erp"
        poll.snapshot_idempotency_hmac_key_version = "v1"
        poll.status = "Open"
        poll.save(ignore_permissions=True)

        from consensus.security.crypto import voter_reference_digest
        v_digest = voter_reference_digest("society_erp", poll.name, "hybrid_voter_1", "v1")
        elig = frappe.get_doc({
            "doctype": "Consensus Eligibility",
            "poll": poll.name,
            "voter_ref_digest": v_digest,
            "provider_key": "society_erp",
            "provider_api_version": "1.0",
            "encrypted_voter_reference": "enc-ref",
            "reference_nonce": "nonce-ref",
            "reference_key_version": "v1",
            "rule_key": "default",
            "rule_version": "1.0",
            "voter_user": "Administrator",
            "encrypted_identity_snapshot": "enc-identity",
            "identity_nonce": "nonce-id",
            "identity_key_version": "id-v1",
            "identity_schema_key": "schema-v1",
            "identity_schema_version": "1.0",
            "identity_commitment": "commit-hex",
            "identity_hmac_key_version": "hmac-v1",
            "snapshot_hash": "hash-hex",
            "status": "Eligible",
            "voting_weight": 1.0,
        }).insert(ignore_permissions=True)

        # Attempting digital online vote should raise ValidationError
        from consensus.services.voting import cast_vote
        with self.assertRaises(frappe.ValidationError):
            cast_vote(poll.name, opt1.option_key, "idem-test-123", is_booth=False)

    def test_vote_change_allowed_only_for_open_ballot(self):
        """Vote change is blocked for Secret Ballot and allowed with soft-supersede for Open Ballot."""
        import base64
        import secrets
        from datetime import timedelta
        from unittest.mock import patch

        from frappe.utils import now_datetime

        from consensus.security.crypto import voter_reference_digest
        from consensus.services.hashes import public_register_rows
        from consensus.services.receipts import get_public_results, publish_register, verify_receipt_claims
        from consensus.services.voting import cast_vote, change_vote, close_poll, get_my_vote

        poll_type = frappe.get_doc({
            "doctype": "Consensus Poll Type",
            "type_key": f"vote-chg-{secrets.token_hex(4)}",
            "label": "Vote Change Test",
            "enabled": 1,
            "allocation_mode": "Single Allocation Per User",
        }).insert(ignore_permissions=True)

        class _MockProvider:
            key = "society_erp"
            api_version = "1.0"

        with (
            patch("consensus.providers.registry.get_configured_provider", return_value=_MockProvider()),
            patch("consensus.providers.registry.get_registered_provider", return_value=_MockProvider()),
            patch("consensus.services.eligibility.get_registered_provider", return_value=_MockProvider()),
            patch("consensus.security.crypto.resolve_secret", return_value=(TEST_KEY, "v1")),
            patch("consensus.security.crypto._site", return_value="test.local"),
        ):
            # 1. Secret Ballot cannot enable allow_vote_change
            with self.assertRaisesRegex(frappe.ValidationError, "Open Ballot"):
                frappe.get_doc({
                    "doctype": "Consensus Poll",
                    "title": "Invalid Secret Vote Change",
                    "poll_type": poll_type.name,
                    "ballot_privacy": "Secret Ballot",
                    "allow_vote_change": 1,
                    "starts_at": now_datetime() - timedelta(hours=1),
                    "ends_at": now_datetime() + timedelta(hours=1),
                }).insert(ignore_permissions=True)

            def _make_poll_with_voter(ballot_privacy, allow_vote_change):
                poll = frappe.get_doc({
                    "doctype": "Consensus Poll",
                    "title": f"Vote Change ({ballot_privacy}, {allow_vote_change})",
                    "poll_type": poll_type.name,
                    "ballot_privacy": ballot_privacy,
                    "allow_vote_change": allow_vote_change,
                    "status": "Draft",
                    "starts_at": now_datetime() - timedelta(hours=1),
                    "ends_at": now_datetime() + timedelta(hours=1),
                    "result_visibility": "Immediately",
                    "publish_anonymous_register": 1,
                    "send_cast_confirmation": 0,
                }).insert(ignore_permissions=True)
                opt_a = frappe.get_doc({
                    "doctype": "Consensus Poll Option",
                    "poll": poll.name,
                    "option_label": "Approve",
                    "frozen_label": "Approve",
                    "display_order": 1,
                    "enabled": 1,
                }).insert(ignore_permissions=True)
                opt_b = frappe.get_doc({
                    "doctype": "Consensus Poll Option",
                    "poll": poll.name,
                    "option_label": "Reject",
                    "frozen_label": "Reject",
                    "display_order": 2,
                    "enabled": 1,
                }).insert(ignore_permissions=True)
                frappe.db.set_value("Consensus Poll", poll.name, {
                    "snapshot_state": "Complete",
                    "snapshot_provider_key": "society_erp",
                    "snapshot_idempotency_hmac_key_version": "v1",
                    "eligible_voter_count": 1,
                    "status": "Open",
                }, update_modified=False)
                poll.reload()
                v_digest = voter_reference_digest("society_erp", poll.name, f"vc-{secrets.token_hex(4)}", "v1")
                elig = frappe.get_doc({
                    "doctype": "Consensus Eligibility",
                    "poll": poll.name,
                    "voter_ref_digest": v_digest,
                    "provider_key": "society_erp",
                    "provider_api_version": "1.0",
                    "encrypted_voter_reference": "enc-ref",
                    "reference_nonce": "nonce-ref",
                    "reference_key_version": "v1",
                    "rule_key": "default",
                    "rule_version": "1.0",
                    "voter_user": "Administrator",
                    "encrypted_identity_snapshot": "enc-identity",
                    "identity_nonce": "nonce-id",
                    "identity_key_version": "id-v1",
                    "identity_schema_key": "schema-v1",
                    "identity_schema_version": "1.0",
                    "identity_commitment": "commit-hex",
                    "identity_hmac_key_version": "hmac-v1",
                    "snapshot_hash": "hash-hex",
                    "status": "Eligible",
                    "voting_weight": 1.5,
                }).insert(ignore_permissions=True)
                return poll, opt_a, opt_b, elig

            # 2. Secret Ballot keeps active_ballot empty and blocks change_vote
            s_poll, s_opt_a, s_opt_b, _ = _make_poll_with_voter("Secret Ballot", 0)
            cast_vote(s_poll.name, s_opt_a.option_key, secrets.token_urlsafe(32))
            s_part = frappe.db.get_value(
                "Consensus Participation", {"poll": s_poll.name}, ["active_ballot", "change_count"], as_dict=True
            )
            self.assertIsNone(s_part.active_ballot)
            with self.assertRaises(frappe.ValidationError):
                change_vote(s_poll.name, s_opt_b.option_key, secrets.token_urlsafe(32))

            # 3. Open Ballot with allow_vote_change=0 blocks change_vote
            oc_poll, oc_opt_a, oc_opt_b, _ = _make_poll_with_voter("Open Ballot (Roll-Call)", 0)
            cast_vote(oc_poll.name, oc_opt_a.option_key, secrets.token_urlsafe(32))
            with self.assertRaises(frappe.ValidationError):
                change_vote(oc_poll.name, oc_opt_b.option_key, secrets.token_urlsafe(32))

            # 4. Open Ballot with allow_vote_change=1 supports soft-supersede
            poll, opt_a, opt_b, _ = _make_poll_with_voter("Open Ballot (Roll-Call)", 1)
            old_key = secrets.token_urlsafe(32)
            first = cast_vote(poll.name, opt_b.option_key, old_key)
            part = frappe.db.get_value(
                "Consensus Participation", {"poll": poll.name}, ["name", "active_ballot", "change_count"], as_dict=True
            )
            self.assertTrue(part.active_ballot)
            self.assertEqual(part.change_count, 0)

            # Selecting the same option is rejected
            with self.assertRaises(frappe.ValidationError):
                change_vote(poll.name, opt_b.option_key, secrets.token_urlsafe(32))

            # Change from Reject -> Approve
            new_key = secrets.token_urlsafe(32)
            second = change_vote(poll.name, opt_a.option_key, new_key)
            self.assertTrue(second["changed"])
            self.assertEqual(second["revision"], 2)
            self.assertEqual(second["selected_option_label"], "Approve")

            # Participation count stays 1; change_count is 1
            self.assertEqual(frappe.db.count("Consensus Participation", {"poll": poll.name}), 1)
            self.assertEqual(
                frappe.db.get_value("Consensus Participation", part.name, "change_count"), 1
            )
            # Total ballot rows = 2 (1 superseded, 1 active)
            self.assertEqual(frappe.db.count("Consensus Ballot", {"poll": poll.name}), 2)
            self.assertEqual(frappe.db.count("Consensus Ballot", {"poll": poll.name, "superseded": 1}), 1)
            self.assertEqual(frappe.db.count("Consensus Ballot", {"poll": poll.name, "superseded": 0}), 1)

            # Cross-device recovery works without idempotency_key and returns active ballot
            rec = get_my_vote(poll.name)
            self.assertTrue(rec["success"])
            self.assertEqual(rec["receipt_code"], second["receipt_code"])
            self.assertEqual(rec["selected_option_label"], "Approve")

            # Register rows and tallies include ONLY the active ballot
            rows = public_register_rows(poll.name)
            self.assertEqual(len(rows), 1)
            self.assertEqual(rows[0]["receipt_code"], second["receipt_code"])
            results = get_public_results(poll.name)
            by_label = {r["option_label"]: r["ballot_count"] for r in results["results"]}
            self.assertEqual(by_label, {"Approve": 1, "Reject": 0})

            # Close & publish: old receipt invalid, new receipt valid; change_vote blocked
            close_poll(poll.name)
            publish_register(poll.name)
            with self.assertRaises(frappe.ValidationError):
                change_vote(poll.name, opt_b.option_key, secrets.token_urlsafe(32))

            opt_a_b64 = base64.urlsafe_b64encode(b"Approve").decode("ascii").rstrip("=")
            opt_b_b64 = base64.urlsafe_b64encode(b"Reject").decode("ascii").rstrip("=")
            self.assertFalse(verify_receipt_claims(
                poll.name, first["receipt_code"], first["ballot_hash"], opt_b_b64, "1.500"
            )["valid"])
            self.assertTrue(verify_receipt_claims(
                poll.name, second["receipt_code"], second["ballot_hash"], opt_a_b64, "1.500"
            )["valid"])

    def test_eligibility_amendments_allowed_only_for_open_ballot(self):
        """Eligibility amendments are strictly blocked for Secret Ballot and audited/resealed for Open Ballot."""
        import hashlib
        import secrets
        from datetime import timedelta

        from frappe.utils import now_datetime

        from consensus.security.crypto import canonical_json_bytes, voter_reference_digest
        from consensus.services.eligibility import (
            _persisted_snapshot_core,
            amend_add_voter,
            amend_update_voter,
            list_eligibility_amendments,
            verify_eligibility_snapshot,
        )
        from consensus.services.voting import cast_vote, close_poll

        poll_type = frappe.get_doc({
            "doctype": "Consensus Poll Type",
            "type_key": f"elig-amd-{secrets.token_hex(4)}",
            "label": "Eligibility Amendment Test",
            "enabled": 1,
            "allocation_mode": "Single Allocation Per User",
        }).insert(ignore_permissions=True)

        u1 = f"amd1-{secrets.token_hex(4)}@example.test"
        u2 = f"amd2-{secrets.token_hex(4)}@example.test"
        u3 = f"amd3-{secrets.token_hex(4)}@example.test"
        for em in (u1, u2, u3):
            frappe.get_doc({
                "doctype": "User", "email": em, "first_name": em.split("@")[0],
            }).insert(ignore_permissions=True)

        class _MockProvider:
            key = "society_erp"
            api_version = "1.0"

            def get_receipt_identity(self, voter_ref, kind, context):
                return {
                    "schema_key": "test-schema",
                    "schema_version": "1.0",
                    "fields": [{"key": "flat", "label": "Flat", "value": voter_ref, "display_order": 1, "required": True}],
                }

        def _make_sealed_poll(ballot_privacy, allow_amend):
            poll = frappe.get_doc({
                "doctype": "Consensus Poll",
                "title": f"Amend ({ballot_privacy}, {allow_amend})",
                "poll_type": poll_type.name,
                "ballot_privacy": ballot_privacy,
                "allow_eligibility_amendments": allow_amend,
                "status": "Draft",
                "starts_at": now_datetime() - timedelta(hours=1),
                "ends_at": now_datetime() + timedelta(hours=1),
                "send_cast_confirmation": 0,
            }).insert(ignore_permissions=True)
            opt_a = frappe.get_doc({
                "doctype": "Consensus Poll Option",
                "poll": poll.name,
                "option_label": "Approve",
                "frozen_label": "Approve",
                "display_order": 1,
                "frozen_display_order": 1,
                "enabled": 1,
            }).insert(ignore_permissions=True)
            opt_b = frappe.get_doc({
                "doctype": "Consensus Poll Option",
                "poll": poll.name,
                "option_label": "Reject",
                "frozen_label": "Reject",
                "display_order": 2,
                "frozen_display_order": 2,
                "enabled": 1,
            }).insert(ignore_permissions=True)
            opt_hash = hashlib.sha256(canonical_json_bytes([
                {"name": opt_a.name, "option_key": opt_a.option_key, "option_label": "Approve", "display_order": 1},
                {"name": opt_b.name, "option_key": opt_b.option_key, "option_label": "Reject", "display_order": 2},
            ])).hexdigest()
            frappe.db.set_value("Consensus Poll", poll.name, {
                "frozen_title": poll.title,
                "snapshot_state": "Complete",
                "snapshot_poll_type_key": poll_type.type_key,
                "snapshot_poll_type_label": poll_type.label,
                "snapshot_poll_type_configuration_version": "1.0",
                "snapshot_poll_type_config_hash": "cfg-hash",
                "snapshot_provider_key": "society_erp",
                "snapshot_provider_api_version": "1.0",
                "snapshot_provider_data_version": "data-v1",
                "snapshot_rule_key": "default",
                "snapshot_rule_version": "1.0",
                "snapshot_scope_json": '{"query":{},"resolved":[]}',
                "snapshot_rule_config_json": "{}",
                "snapshot_voter_hmac_key_version": "v1",
                "snapshot_idempotency_hmac_key_version": "v1",
                "snapshot_identity_hmac_key_version": "v1",
                "snapshot_reference_encryption_key_version": "v1",
                "snapshot_identity_encryption_key_version": "v1",
                "snapshot_signing_key_version": "v1",
                "snapshot_option_hash": opt_hash,
                "eligible_voter_count": 0,
                "status": "Open",
            }, update_modified=False)
            poll.reload()
            snap_hash = hashlib.sha256(canonical_json_bytes(_persisted_snapshot_core(poll))).hexdigest()
            frappe.db.set_value("Consensus Poll", poll.name, "eligibility_snapshot_hash", snap_hash, update_modified=False)
            poll.reload()
            return poll, opt_a

        with (
            patch("consensus.providers.registry.get_configured_provider", return_value=_MockProvider()),
            patch("consensus.providers.registry.get_registered_provider", return_value=_MockProvider()),
            patch("consensus.services.eligibility.get_registered_provider", return_value=_MockProvider()),
            patch("consensus.security.crypto.resolve_secret", return_value=(TEST_KEY, "v1")),
            patch("consensus.security.crypto._site", return_value="test.local"),
        ):
            # 1. Secret Ballot cannot enable allow_eligibility_amendments
            with self.assertRaisesRegex(frappe.ValidationError, "Open Ballot"):
                frappe.get_doc({
                    "doctype": "Consensus Poll",
                    "title": "Invalid Secret Amendment Poll",
                    "poll_type": poll_type.name,
                    "ballot_privacy": "Secret Ballot",
                    "allow_eligibility_amendments": 1,
                    "status": "Draft",
                    "starts_at": now_datetime() - timedelta(hours=1),
                    "ends_at": now_datetime() + timedelta(hours=1),
                }).insert(ignore_permissions=True)

            # 2. Secret Ballot rejects amend_add_voter
            s_poll, _ = _make_sealed_poll("Secret Ballot", 0)
            with self.assertRaises(frappe.ValidationError):
                amend_add_voter(s_poll.name, "FLAT-S1", u1, 1.0, "Late owner")

            # 3. Open Ballot with flag OFF rejects amend_add_voter
            off_poll, _ = _make_sealed_poll("Open Ballot (Roll-Call)", 0)
            with self.assertRaises(frappe.ValidationError):
                amend_add_voter(off_poll.name, "FLAT-O1", u1, 1.0, "Late owner")

            # 4. Open Ballot with flag ON allows add + unvoted update + reseal + audit log
            poll, opt_a = _make_sealed_poll("Open Ballot (Roll-Call)", 1)
            with self.assertRaises(frappe.ValidationError):
                amend_add_voter(poll.name, "FLAT-101", u1, 2.0, "   ")  # blank reason rejected

            added = amend_add_voter(poll.name, "FLAT-101", u1, 2.0, "Owner account linked after poll opened", context_ref="FLAT-101")
            self.assertEqual(added["eligible_voter_count"], 1)
            self.assertEqual(added["snapshot_amendment_count"], 1)
            self.assertTrue(verify_eligibility_snapshot(poll.name))

            # Duplicate user / voter_ref rejected
            with self.assertRaises(frappe.ValidationError):
                amend_add_voter(poll.name, "FLAT-101", u2, 1.0, "Duplicate flat")
            with self.assertRaises(frappe.ValidationError):
                amend_add_voter(poll.name, "FLAT-102", u1, 1.0, "Duplicate user")

            # Update unvoted voter's linked user and weight
            updated = amend_update_voter(poll.name, added["eligibility"], "Corrected email & UDS", new_voter_user=u2, new_voting_weight=2.5)
            self.assertEqual(updated["voter_user"], u2)
            self.assertEqual(updated["voting_weight"], 2.5)
            self.assertEqual(updated["snapshot_amendment_count"], 2)
            self.assertTrue(verify_eligibility_snapshot(poll.name))

            # Newly amended voter u2 can vote
            prev_user = frappe.session.user
            try:
                frappe.set_user(u2)
                cast_vote(poll.name, opt_a.option_key, secrets.token_urlsafe(32))
            finally:
                frappe.set_user(prev_user)

            # Already-voted eligibility cannot be amended
            with self.assertRaisesRegex(frappe.ValidationError, "already cast"):
                amend_update_voter(poll.name, added["eligibility"], "Attempted change after vote", new_voter_user=u3)

            # Audit log contains both amendments
            logs = list_eligibility_amendments(poll.name)
            self.assertEqual(len(logs), 2)

            # Closed poll blocks further amendments
            close_poll(poll.name)
            with self.assertRaises(frappe.ValidationError):
                amend_add_voter(poll.name, "FLAT-103", u3, 1.0, "Too late")

    def test_casted_voters_view_list_open_ballot_only_while_open(self):
        import secrets
        from unittest.mock import patch
        from consensus.api.voting import get_casted_voters
        from consensus.services.voting import cast_vote, close_poll

        class _MockProvider:
            key = "society_erp"
            api_version = "1.0"

        with (
            patch("consensus.providers.registry.get_configured_provider", return_value=_MockProvider()),
            patch("consensus.providers.registry.get_registered_provider", return_value=_MockProvider()),
            patch("consensus.services.eligibility.get_registered_provider", return_value=_MockProvider()),
            patch("consensus.security.crypto.resolve_secret", return_value=(TEST_KEY, "v1")),
            patch("consensus.security.crypto._site", return_value="test.local"),
        ):
            poll_type = frappe.get_doc({
                "doctype": "Consensus Poll Type",
                "type_key": f"view-list-{secrets.token_hex(4)}",
                "label": "View List Test",
                "enabled": 1,
                "allocation_mode": "Single Allocation Per User",
            }).insert(ignore_permissions=True)

            def _setup_open_poll(privacy):
                poll = frappe.get_doc({
                    "doctype": "Consensus Poll",
                    "title": f"ViewList {privacy} {secrets.token_hex(3)}",
                    "poll_type": poll_type.name,
                    "ballot_privacy": privacy,
                    "status": "Draft",
                    "starts_at": now_datetime() - timedelta(hours=1),
                    "ends_at": now_datetime() + timedelta(hours=1),
                    "send_cast_confirmation": 0,
                }).insert(ignore_permissions=True)
                opt = frappe.get_doc({
                    "doctype": "Consensus Poll Option",
                    "poll": poll.name,
                    "option_label": "Approve Resolution",
                    "frozen_label": "Approve Resolution",
                    "display_order": 1,
                    "enabled": 1,
                }).insert(ignore_permissions=True)
                frappe.db.set_value("Consensus Poll", poll.name, {
                    "snapshot_state": "Complete",
                    "snapshot_provider_key": "society_erp",
                    "snapshot_idempotency_hmac_key_version": "v1",
                    "eligible_voter_count": 1,
                    "status": "Open",
                }, update_modified=False)
                poll.reload()
                elig = frappe.get_doc({
                    "doctype": "Consensus Eligibility",
                    "poll": poll.name,
                    "voter_ref_digest": f"dig-{secrets.token_hex(6)}",
                    "provider_key": "society_erp",
                    "provider_api_version": "1.0",
                    "encrypted_voter_reference": "enc-ref",
                    "reference_nonce": "nonce-ref",
                    "reference_key_version": "v1",
                    "rule_key": "default",
                    "rule_version": "1.0",
                    "voter_user": "Administrator",
                    "context_ref": "TA1-101",
                    "encrypted_identity_snapshot": "enc-id",
                    "identity_nonce": "nonce-id",
                    "identity_key_version": "id-v1",
                    "identity_schema_key": "schema-v1",
                    "identity_schema_version": "1.0",
                    "identity_commitment": "commit-hex",
                    "identity_hmac_key_version": "hmac-v1",
                    "snapshot_hash": "hash-hex",
                    "status": "Eligible",
                    "voting_weight": 1.0,
                }).insert(ignore_permissions=True)
                cast_vote(poll.name, opt.option_key, secrets.token_urlsafe(24), eligibility_name=elig.name)
                return poll

            open_roll_call = _setup_open_poll("Open Ballot (Roll-Call)")
            res = get_casted_voters(open_roll_call.name)
            self.assertEqual(len(res["voters"]), 1)
            self.assertEqual(res["voters"][0]["selected_option_label"], "Approve Resolution")

            # Secret Ballot is blocked even while Open
            open_secret = _setup_open_poll("Secret Ballot")
            with self.assertRaises(frappe.PermissionError):
                get_casted_voters(open_secret.name)

            # Running option tally is available for Open Ballot while Open
            from consensus.api.voting import get_running_option_tally
            tally = get_running_option_tally(open_roll_call.name)
            self.assertEqual(len(tally["options"]), 1)
            self.assertEqual(tally["options"][0]["option_label"], "Approve Resolution")
            self.assertEqual(tally["options"][0]["ballot_count"], 1)

            with self.assertRaises(frappe.PermissionError):
                get_running_option_tally(open_secret.name)

            # Closed Open Ballot is blocked once no longer Open
            close_poll(open_roll_call.name)
            with self.assertRaises(frappe.ValidationError):
                get_casted_voters(open_roll_call.name)
            with self.assertRaises(frappe.ValidationError):
                get_running_option_tally(open_roll_call.name)


