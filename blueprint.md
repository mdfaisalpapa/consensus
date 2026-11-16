 Project Blueprint: Consensus Cryptographic Voting Engine & Society ERP Integration
  ──────
  ## 1. Executive Summary & Architectural Invariants

  The Consensus system is an enterprise-grade, cryptographically verifiable, and privacy-
  preserving voting engine built natively on the Frappe framework. It decouples the
  mathematical and cryptographic guarantees of voting from the domain-specific business rules
  of membership organizations.

  In this integration, Society ERP (housing society management) acts as a trusted voter
  provider for Consensus, enabling transparent elections (e.g., AGMs, Management Committee
  elections, and resident referendums) for the 1,220 residential units of Kendriya Vihar
  Phase 3 (KVC3).

       ┌────────────────────────────────────────────────────────┐
       │                  SOCIETY ERP APP                       │
       │  (Flats, Blocks, Owners, Tenants, UDS Weights, Dues)   │
       └──────────────────────────┬─────────────────────────────┘
                                  │ Trusted Hook Registry
                                  │ (VoterProvider Protocol v1.0)
       ┌──────────────────────────▼─────────────────────────────┐
       │                   CONSENSUS APP                        │
       │  (Poll Lifecycle, Eligibility Freeze, Anonymous Vote,  │
       │   HMAC Pseudonyms, Signed PDF Receipts, Merkle Tally)  │
       └────────────────────────────────────────────────────────┘

  ### Core Invariants & Boundaries

  1. ERPNext Independence: The Consensus core depends exclusively on Frappe. It contains zero
  ERPNext dependencies, accounting logic, or assumptions about flats, blocks, floors, owners,
  or tenants.
  2. Strict Privacy Boundary: Absolute decoupling between identity records (Consensus
  Eligibility, Consensus Participation) and anonymous votes (Consensus Ballot). No relational
  link, shared transaction ID, or voter digest ever crosses into the ballot storage.
  3. Cryptographic Determinism: Electorate rolls are frozen prior to opening into canonical,
  reproducible hash trees. A poll cannot open on mutable data.
  4. Authoritative UDS Weighting: In Association Voting, voting power is proportional to the
  Undivided Share of Land (UDS) held by each eligible flat.
  ──────
  ## 2. Component Architecture & End-to-End Data Flow

  │ Diagram exceeds terminal width (314 > 95 cols)
  │ Displayed as code block. Widen terminal to view inline.

    flowchart TD
        subgraph SocietyERP["Society ERP (Provider Layer)"]
            Flats["Residential Flats (1,220 units)"]
            UDS["Authoritative UDS (Customer.custom_uds)"]
            Owners["Active Owners & Frappe Users"]
            Pub["Electorate Publication (ELEC-PUB)"]
            Provider["SocietyERPProvider (society_erp_association_provider)"]

            Flats --> Pub
            UDS --> Pub
            Owners --> Pub
            Pub --> Provider
        end

        subgraph ConsensusCore["Consensus Core (Voting Engine)"]
            Registry["Site-Aware Hook Registry"]
            PollMgr["Poll & Scope Manager"]
            Snap["Deterministic Eligibility Snapshot"]
            CastEngine["Atomic Vote Casting Engine"]
            Secrets["SecretResolver Interface"]

            Provider --> Registry
            Registry --> PollMgr
            PollMgr --> Snap
            Snap --> CastEngine
            Secrets --> CastEngine
        end

        subgraph StorageSecurity["Privacy-Separated Data Layer"]
            subgraph IdentitySide["Identity-Side Storage (Protected)"]
                Elig["Consensus Eligibility (HMAC Voter Ref, Encrypted Data)"]
                Part["Consensus Participation (Poll + Voter Ref Digest)"]
            end

            subgraph AnonSide["Anonymous Storage (Unlinkable)"]
                Ballot["Consensus Ballot (Receipt Code, Option, Weight, Ballot Hash)"]
                Options["Consensus Poll Option"]
            end

            Snap --> Elig
            CastEngine --> Part
            CastEngine --> Ballot
            Options --> Ballot
        end

        subgraph Verification["Receipt & Audit Verification"]
            ReceiptPDF["Signed PDF Receipt (ReportLab + pyHanko)"]
            PubReg["Public Anonymous Ballot Register"]
            GuestVerify["Guest Receipt Verification API"]

            Ballot --> PubReg
            Elig --> ReceiptPDF
            Ballot --> ReceiptPDF
            PubReg --> GuestVerify
        end
  ──────
  ## 3. Trusted Provider Contract (protocol.py)

  Society ERP registers with Consensus via the consensus_voter_providers Frappe hook,
  implementing the typed VoterProvider interface:

    get_metadata() -> ProviderMetadata
    list_scope_types(context) -> ScopeType[]
    list_scope_entities(scope_type, query, parent_ref, context) -> ScopeEntity[]
    resolve_scope_entities(scope_type, entity_refs, context) -> ScopeEntity[]
    validate_scope_query(query, poll_context) -> CanonicalScopeQuery
    validate_rule_configuration(rule_key, config, poll_type, poll_context) ->
    CanonicalRuleConfig
    begin_voter_snapshot(poll_context) -> ProviderSnapshotToken
    get_voter_candidates(query, poll_context, snapshot_token, cursor, page_size) ->
    CandidatePage
    evaluate_eligibility(candidate, poll_context, effective_rule_config) ->
    EligibilityDecision
    get_receipt_identity(voter_ref, purpose, schema_version) -> ReceiptIdentity
    get_contact_destination(voter_ref, channel) -> ContactDestination
    send_voter_message(voter_ref, channel, message_type, payload) -> MessageDispatchResult

  ### Omnichannel Voter Verification & Bot Gateway Architecture

  Consensus operates as a universal, organization-agnostic voting engine. Since Consensus and the
  trusted provider integration execute within the same verified Frappe environment across trusted
  in-process hooks, Consensus delegates messaging entirely to the host organization's provider.
  No messaging API keys, vendor tokens, or bot passwords need to be stored in Consensus.

  1. Multi-Channel Verification Selection:
     • Configured via independent checkboxes on Consensus Poll:
        • allow_email_auth: Deliver OTP verification via Email.
        • allow_telegram_auth: Deliver OTP / authorization via Telegram bot.
        • allow_whatsapp_auth: Deliver OTP / authorization via WhatsApp bot.
        • allow_sms_auth: Deliver OTP via SMS gateway.
     • Voters select their preferred verification channel directly on the voter portal (/consensus-vote).

  2. Poll-Level Channel Identity (Zero Secrets Required):
     • telegram_bot_username: (e.g., @KVC3SocietyBot) Public bot handle displayed to the voter for direct 1-tap Telegram launch.
     • whatsapp_bot_number: (e.g., +919876543210) Public bot phone number displayed to the voter for direct WhatsApp chat initiation.
     • Zero Access Keys / Tokens: The host organization's trusted provider implementation
       (e.g., Society ERP) already owns and manages its internal bot connections, credentials, and
       dispatch infrastructure. Consensus simply calls the trusted in-process provider hook.

  3. Cryptographic Secrecy & Zero-Knowledge Messaging:
     • Strict Privacy Boundary: The bot messaging channel is strictly restricted to authorization OTPs,
       portal launch links, and zero-knowledge cast confirmations ("Vote recorded for Flat 304 at 10:45 AM").
     • Absolute Secrecy Guarantee: Candidate choices, ballot hashes, and receipt codes are NEVER
       sent over WhatsApp or Telegram. Host organization admins cannot deanonymize any vote by
       inspecting bot server logs or chat histories.
     • Persistent Receipt Recovery: The signed PDF receipt is rendered inside the voter's private
       browser session and preserved via client-side localStorage, ensuring the receipt is never lost
       even if the user exits without downloading.

  ### Physical Booth, Kiosk & Hybrid Voting Architecture

  Consensus provides native architectural support for Concurrent Hybrid Elections, where voters
  can participate either digitally online (via mobile/web portal) or physically in person at an election booth.

  1. Concurrent Hybrid Polling & Multi-Mode Voting:
     • Voting Mode Options on Consensus Poll:
        - Digital Online Only: Remote web/bot voting only.
        - Physical Booth Only: In-person polling booth voting only.
        - Hybrid (Digital & Physical Booth): Both channels run concurrently on the same frozen roll.
     • Strict Prevention of Double Voting:
        - Both channels operate against the identical frozen eligibility record (Consensus Eligibility).
        - Casting uses pessimistic row-level locking (_locked_row) and a database UNIQUE(poll, voter_ref_digest)
          constraint on Consensus Participation. If an online vote is cast, in-person check-in is instantly
          blocked on the officer console, and vice-versa.

  2. Physical In-Person Flow with Organization Booth Device (Kiosk):
     • Direct Polling Officer Check-In (No Bot Messaging Required):
        1. Voter arrives at the verification desk and presents government photo ID / physical society proof.
        2. Polling Officer validates identity on the desk console (/consensus-booth) and taps "Authorize Booth Ballot".
        3. Consensus generates a single-use 6-digit activation PIN (valid for 5-10 minutes) and locks the roll entry.
        4. Voter enters the private voting compartment, types the PIN on the organization kiosk tablet/PC.
        5. Kiosk validates token, destroys it immediately (single-use), and displays the ballot options.
        6. Voter selects their choice and taps "Cast Secret Vote".
     • Automated Ephemeral Kiosk Lockdown:
        - Instant Session Purging: Upon submission, the kiosk immediately executes localStorage.clear(),
          sessionStorage.clear(), clears runtime DOM objects, and resets to the locked PIN activation screen.
        - The next voter or booth attendant has zero access to previous ballot choices or browser history.

  3. Physical Thermal Receipt Slips & Ballot Secrecy Protection:
     • Hardware Thermal Slip Printer (VVPAT Model):
        - Connected directly to the booth compartment kiosk (ESC/POS thermal slip printer).
        - Prints an immediate physical verification slip containing: Poll Title, Timestamp, Voting Weight,
          Selected Choice, Receipt Code, SHA-256 Ballot Hash, and Public Register QR code.
     • Critical Secrecy Safeguard (No Identity on Paper Slip):
        - The printed thermal slip deliberately OMITS the voter's name and flat number.
        - This protects the voter from coercion, vote-buying ("show me your slip"), or accidental privacy loss
          if dropped on the clubhouse floor.
     • Zero-Knowledge Out-of-Band Notification:
        - Any notification sent to the voter's WhatsApp/phone contains strictly generic participation info
          ("In-person ballot recorded for Flat 304 at Polling Station #1 at 11:42 AM").
        - Receipt codes and candidate choices are NEVER transmitted over digital push messages, preventing
          system administrators from correlating chat histories with the public register.

  ### Voting Scope & Weight Policies

   Voting Scope / Poll… │ Eligible Entity      │ Allocation Unit      │ Voting Weight Rule
  ──────────────────────┼──────────────────────┼──────────────────────┼──────────────────────
   Association Voting   │ Active Flat Owners   │ Per residential unit │ Authoritative Flat
   (AGM)                │                      │                      │ UDS (sq.ft to 3
                        │                      │                      │ decimal places)
   Committee Voting     │ Qualifying AOA       │ Per MC member        │ 1.000 (Unit weight
                        │ Members              │                      │ per member)
   Resident Poll        │ Eligible Flats       │ Per flat             │ 1.000 (Unit weight
                        │                      │                      │ per flat)
  ──────
  ## 4. Privacy Boundary & Data Model Separation

    📊 Diagram (unsupported type)
    ──────────────────────────────
    erDiagram
        CONSENSUS_POLL ||--o{ CONSENSUS_POLL_OPTION : offers
        CONSENSUS_POLL ||--o{ CONSENSUS_POLL_SCOPE : selects
        CONSENSUS_POLL ||--o{ CONSENSUS_ELIGIBILITY : freezes
        CONSENSUS_ELIGIBILITY ||--o| CONSENSUS_PARTICIPATION : records
        CONSENSUS_POLL ||--o{ CONSENSUS_PARTICIPATION : tracks
        CONSENSUS_POLL ||--o{ CONSENSUS_BALLOT : receives
        CONSENSUS_POLL_OPTION ||--o{ CONSENSUS_BALLOT : records_choice

  ### Database Constraints & Isolation Guarantees

  1. Consensus Eligibility (Identity-Side):
      • Unique Index: (poll, voter_ref_digest)
      • Stores: Domain-separated HMAC-SHA-256 voter digest, AES-256-GCM encrypted provider
      reference, encrypted display identity snapshot, and assigned voting weight.
      • Access: Restricted to Eligibility Officers and internal engine. Never exposed to Desk
      reports or public APIs.
  2. Consensus Participation (Participation Tracker):
      • Unique Index: (poll, voter_ref_digest)
      • Stores: Proof that voter cast their ballot; contains zero option choices, receipt
      codes, or links to Consensus Ballot.
  3. Consensus Ballot (Anonymous Vote):
      • Unique Index: (poll, receipt_code) and (poll, idempotency_hmac_key_version,
      idempotency_digest)
      • Stores: High-entropy cryptographically random receipt_code, option chosen, voting
      weight, timestamp, and canonical SHA-256 ballot hash.
      • Contains zero user IDs, owner names, flat numbers, or foreign keys pointing to
      identity tables.

  ──────
  ## 5. Cryptography & Security Specifications

    Canonical Voter Digest Input:
      HMAC-SHA-256(Key_VoterRef, "consensus:voter-ref:v1" || Site_ID || Provider_Key ||
      Poll_ID || Voter_Ref)

    Deterministic Snapshot Hash:
      SHA-256(Manifest Metadata || Sorted[Voter_Digest || Decimal_Weight || Status ||
      Identity_Commitment])

    Canonical Ballot Hash:
      SHA-256(Compact_JSON({ "cast_on", "option_label", "poll", "receipt_code",
      "selected_option", "voting_weight" }))

    Canonical Register Hash:
      SHA-256(Compact_JSON(Sorted_By_Receipt([ receipt_code, option_label, selected_option,
      voting_weight, ballot_hash ])))

  1. Voter-Reference Pseudonymization:
      • Keyed HMAC-SHA-256 over domain-separated strings.
      • Pinned per poll: prevents cross-poll or cross-site tracking of the same voter.
  2. At-Rest Identity Encryption:
      • AES-256-GCM with distinct nonces and authenticated associated data (AAD) binding site,
      poll, provider, and voter_digest.
  3. Idempotency & Safe Retry:
      • Prevents double voting and enables receipt recovery without retaining client raw
      tokens.
  4. Cryptographic PDF Receipts:
      • Generated dynamically post-commit using ReportLab.
      • Cryptographically signed with pyHanko using standard CMS/PKCS#7 detached digital
      signatures.
  5. SecretResolver Architecture:
      • Decoupled from hardcoded files or environments; handles signing keys, AES-GCM
      encryption keys, and HMAC key versions dynamically.

  ──────
  ## 6. Implementation Lifecycle & Milestones

   Milestone / Phase                │ Scope & Deliverables                      │ Status
──────────────────────────────────┼──────────────────────────────────────────┼─────────────
 Phase 1: Core Foundation         │ Standalone consensus app, Hook Registry, │ Completed
                                  │ SecretResolver interface, Cryptographic  │
                                  │ primitives, Core DocTypes (Consensus     │
                                  │ Poll, Scope, Type).                      │
 Phase 2: Eligibility Engine      │ Provider scope resolution, paginated     │ Completed
                                  │ cursor snapshots, AES-GCM identity       │
                                  │ encryption, deterministic roll manifest  │
                                  │ hashing.                                 │
 Phase 3: Voting Engine           │ Atomic cast transaction, HMAC            │ Completed
                                  │ idempotency, participation tracking,     │
                                  │ anonymous ballot schema, double-voting   │
                                  │ prevention.                              │
 Phase 4: Receipts & Verification │ ReportLab PDF engine, pyHanko visible    │ Completed
                                  │ digital signatures, QR payload encoding, │
                                  │ public anonymous register, guest         │
                                  │ verification API.                        │
 Phase 5: Society ERP Integration │ SocietyERPProvider adapter in            │ Completed
                                  │ society_erp, integration settings,       │
                                  │ electorate publication synchronization,  │
                                  │ dues eligibility rules.                  │
 Phase 6: Voter Portal UI & UX    │ Responsive tabbed voter portal           │ Completed
                                  │ (/consensus-vote), standalone / iframe   │
                                  │ close action, active & closed poll cards,│
                                  │ dynamic turnout metrics & audit views.   │
 Phase 7: Omnichannel Bot Gateway │ Delegated multi-channel verification     │ Completed
                                  │ (Email, WhatsApp, Telegram, SMS),        │
                                  │ poll-level bot username/phone handles    │
                                  │ (zero secrets), zero-knowledge alerts.   │
 Phase 8: In-Person Booth & Kiosk │ Polling Officer desk console             │ Planned
                                  │ (/consensus-booth), 1-time activation PIN│
                                  │ slips, kiosk auto-purge, ESC/POS thermal │
                                  │ anonymous receipt slip printing.         │
 Phase 9: Concurrent Hybrid Engine│ Simultaneous digital & booth voting on   │ Planned
                                  │ single frozen roll, pessimistic row-lock │
                                  │ double-voting prevention, channel audit. │
 Milestone C: Acceptance Testing  │ End-to-end simulation on staging / clone │ In Progress
                                  │ (kvc3-test.local / kvc3.local):          │
                                  │ • Stage 1: Electorate census, UDS weights│ (Completed)
                                  │   (1,221 flats, 536,532 sq.ft mapped)    │
                                  │ • Stage 2: Publication & resident        │ (Completed)
                                  │   objection resolution workflow          │
                                  │ • Stage 3: Live end-to-end hybrid voting │ (Next Milestone)
                                  │   run (digital + booth on KVC3 dataset)  │
                                  │ • Stage 4: High-volume stress testing &  │ (Pending Execution)
                                  │   concurrency verification on real DB    │
──────
  ## 7. Golden Operational Rules for Execution

  
  │ Caution
  │ Zero Exposure of Secrets:
  │
  │ • Cryptographic signing keys, MariaDB passwords, and the site encryption_key must never be
  │ printed, logged, or exposed in tool outputs or reports.

────────────────────────────────────────────────────────────

   Overview: Milestones A, B, and C

  The project is structured into three progressive milestones that decouple the generic,
  cryptographic voting engine from domain-specific housing society rules:

    ┌─────────────────────────────────┐     ┌─────────────────────────────────┐
        ┌─────────────────────────────────┐
    │          MILESTONE A            │     │          MILESTONE B            │     │
             MILESTONE C            │
    │ Core Foundation & Eligibility   │ ──► │ Voting Pipeline, Receipts &     │ ──► │ Society
    ERP Integration &       │
    │ • Standalone Consensus App      │     │   Concurrency Hardening         │     │
      Staging Acceptance Testing    │
    │ • Provider Protocol & Crypto    │     │ • Atomic Cast & Anonymity       │     │ •
    SocietyERPProvider Adapter    │
    │ • Deterministic Snapshot Freeze │     │ • Signed PDF & Merkle Register  │     │ • UDS
    Weighting & Census        │
    │ [STATUS: COMPLETED & ACCEPTED]  │     │ [STATUS: COMPLETED & ACCEPTED]  │     │
    [STATUS: ACTIVE / IN PROGRESS]  │
    └─────────────────────────────────┘     └─────────────────────────────────┘
        └─────────────────────────────────┘
  ──────
  ## 1. Milestone A: Core Foundation & Eligibility Engine

  Status: ✅ Completed & Formally Accepted
  Environment: Validated on erptest.local

  ### Scope & Deliverables

  Milestone A established the foundational consensus Frappe application as a standalone,
  reusable voting core independent of ERPNext.

  • Standalone App Architecture:
      • Initialized the consensus repository and core DocTypes (Consensus Poll, Consensus
      Poll Type, Consensus Poll Scope, Consensus Poll Option).
      • Defined the site-aware Provider Registry (preventing multi-tenant hook leaks across
      Bench workers).
  • VoterProvider Protocol (v1.0):
      • Implemented the typed contract defining scope discovery, query validation, and
      paginated voter candidate retrieval.
  • Cryptographic Primitives & Storage Security:
      • Defined the SecretResolver interface to manage key lifecycles outside the database
      and Git.
      • Implemented AES-256-GCM encryption with domain-bound Authenticated Associated Data
      (AAD) for identity data at rest.
      • Implemented keyed HMAC-SHA-256 for voter references (consensus:voter-ref:v1),
      producing unique, uncorrelatable digests per poll.
  • Deterministic Electorate Snapshots:
      • Paginated cursor snapshots that freeze eligible voter records, allocations, and
      weights into an immutable canonical manifest hash.

  ──────
  ## 2. Milestone B: Voting Engine, Receipts & Concurrency Hardening

  Status: ✅ Completed & Formally Accepted
  Environment: Validated on erptest.local

  ### Scope & Deliverables

  Milestone B implemented the live voting pipeline, anonymous ballot storage, digital
  signature infrastructure, and rigorous security/concurrency validation.

  • Atomic Vote Casting & Privacy Boundary:
      • Strict database transaction separation:
          • Identity side: Consensus Eligibility and Consensus Participation.
          • Anonymous side: Consensus Ballot (contains no foreign key, user ID, or voter
          digest linking to identity records).
      • Client idempotency with pseudonymous HMAC digest (idempotency_digest) enabling safe
      retry and receipt recovery without storing raw client tokens.
      • Voter authorization via timed One-Time Passwords (OTP).
  • Digital PDF Receipts & Verification:
      • ReportLab PDF generator rendering voter identity snapshot, selected option, receipt
      code, and ballot hash.
      • Digital document signing via pyHanko applying visible, standard CMS/PKCS#7
      cryptographic signatures.
      • Anonymous QR claims encoding receipt verification parameters.
  • Public Register & Guest Audit:
      • Read-only Public Anonymous Ballot Register (/consensus-register).
      • Deterministic register hashing and CSV/PDF export generation.
  • Concurrency & Tamper Validation (Stage 4):
      • MariaDB Concurrency Hardening: Implemented explicit row locking (for_update=True and
      _locked_row) on Poll, Eligibility, Participation, and Ballot to prevent race conditions
      during high-volume voting.
      • Simulated simultaneous duplicate submissions, double voting, out-of-order retries,
      and invalid signature submissions. All negative constraints passed with zero integrity
      breaches.

  ──────
  ## 3. Milestone C: Society ERP Integration & Staging Acceptance

  Status: 🟡 Active / In Progress
  Environment: Staging / Production clone (Database: kvc3.local / _kvc3_test_db)

  ### Scope & Connection to Milestones A & B

  While Milestones A and B validated the generic Consensus engine with synthetic test
  providers, Milestone C connects Consensus to real-world residential housing operations in
  Society ERP.

  • Society ERP Provider Adapter (society_erp_association_provider):
      • Translates housing records (Flats, Blocks, Customers/Owners, Tenants, and Dues) into
      generic Consensus voter candidate pages.
  • Electorate Publication Workflow (Electorate Publication):
      • Electorate publication state machine (Draft ➔ Published ➔ Approved / Certified).
      • Strict exclusion of commercial developer units (CGEWHO) and tenants (zero tenants
      permitted to vote).
      • Resident objection and resolution audit trail.
  • UDS-Based Voting Weights:
      • Authoritative flat UDS (Customer.custom_uds) applied as the mathematical voting
      weight for Association Voting (AGMs). Total registered: 1,221 units, 536,532 sq.ft.
  • Acceptance Testing & Live Readiness:
      • Stage 1 (Census & UDS validation) and Stage 2 (Electorate publication & resident objection workflow) completed.
      • Stage 3 (Live end-to-end voting execution) and Stage 4 (High-concurrency load testing & audit verification) pending execution.

  ──────
  ## 4. Milestone D: Frontend & Voter Portal Experience (Completed)

  Status: ✅ Completed
  Environment: Validated on kvc3.local

  • Responsive Tabbed Voter Portal:
      • Tabbed navigation separating Active and Closed polls with live counts.
      • Support for standalone display (e.g. Telegram WebApp, iframe modals) with auto-close button.
      • Turnout metrics, option breakdown, and voter eligibility cards.
  • Verification & Auditability:
      • Public anonymous register with CSV/PDF exports.
      • Guest receipt verification using ReportLab and pyHanko cryptographic signatures.

  ──────
  ## 5. Milestone E: Physical Booth, Kiosk & Hybrid Voting (Completed)

  Status: ✅ Completed
  Environment: Validated on kvc3.local (consensus app)

  • Dual-Mode Hybrid Polling Engine:
      • Concurrent digital online and physical booth voting on the same frozen roll.
      • Strict mode guards (Physical Booth Only, Digital Online Only, Hybrid).
      • Serialized database row locks on Consensus Eligibility and Participation to eliminate cross-mode race conditions and double voting.
  • Polling Officer Verification Console (/consensus-booth):
      • Role: Consensus Polling Officer with access to face-to-face identity verification.
      • Real-time electorate lookup against the frozen roll.
      • 1-tap single-use 6-digit PIN generation hashed with site-specific salt.
  • Organization Kiosk Compartment (/consensus-kiosk):
      • Full-screen, touch-friendly UI for booth tablet/touchscreen.
      • Single-use PIN verification with immediate token destruction (preventing replay).
      • Ephemeral kiosk session token wiped on cast or cancellation.
  • Anonymous Thermal Receipt Slip (VVPAT):
      • ESC/POS compatible thermal paper audit slip with window.print() automation.
      • Strict Zero-Knowledge: Slip prints choice, receipt code, timestamp, and ballot hash, with ZERO voter identity fields to prevent vote-buying or coercion.
      • Automated session purge and countdown reset to PIN lock screen.
  • Form & Schema Optimization:
      • Consensus Poll DocType logically reorganized into functional sections.
      • Technical cryptographic and post-snapshot fields collapsed by default to keep the creation form clean.
      • Removed redundant ballot_privacy from Consensus Poll Type; privacy mode is configured directly on the Poll.

  ──────
  ## 6. Implementation Status & Roadmap Summary

  ### Completed Work (Phases 1 - 9)
  - [x] **Phase 1: Cryptographic Primitives & Key Management** (Domain-separated HMAC, AES-256-GCM, SecretResolver).
  - [x] **Phase 2: Electorate Roll & Deterministic Snapshots** (Canonical JSON sorting, SHA-256 Merkle root, frozen identity state).
  - [x] **Phase 3: Atomic Anonymous Vote Casting** (Row locking, strict privacy separation between Eligibility and Ballot, HMAC idempotency).
  - [x] **Phase 4: Cryptographic Receipts & Guest Verification** (ReportLab PDF generation, pyHanko CMS digital signatures, anonymous QR claims, public register).
  - [x] **Phase 5: Responsive Voter Portal UI** (Tabbed Active/Closed polls, Telegram WebApp support, permanent localStorage receipt recovery).
  - [x] **Phase 6: Omnichannel Bot Verification & Zero-Knowledge Alerts** (Email, Telegram Bot, WhatsApp Bot, SMS OTP dispatch; zero-knowledge push notifications).
  - [x] **Phase 7: Physical Booth Kiosk & VVPAT Thermal Slips** (Officer Console `/consensus-booth`, single-use PIN hashing and burn, Kiosk `/consensus-kiosk`, anonymous thermal slips).
  - [x] **Phase 8: Concurrent Hybrid Polling Engine** (Shared frozen roll, serialized database guards preventing online/booth double voting).
  - [x] **Phase 9: DocType Layout & Schema Refinement** (Logical field grouping, collapsible technical metadata, removal of duplicate privacy configs).

  ### Pending Work (Phase 10: Staging Dry Run & Live Association Election)
  - [ ] **Stage 3: End-to-End Hybrid Election Dry Run on kvc3.local**
      - Configure a full mock poll with residential flats from Society ERP.
      - Execute concurrent test voting: 50% remote (web/bot) and 50% in-person kiosk.
      - Validate automated thermal printing, instant session resets, and register certification.
  - [ ] **Stage 4: Hardware Terminal Deployment**
      - Deploy physical kiosk tablet in kiosk lockdown mode at the polling station.
      - Connect thermal receipt printer (ESC/POS 80mm) to kiosk terminal.
      - Train designated Polling Officers on desk console check-in workflow.

  ──────
  ## Milestone Comparison Matrix

  Dimension          │ Milestone A/B        │ Milestone C (Society ERP) │ Milestone E (Booth & Hybrid)
  ───────────────────┼──────────────────────┼───────────────────────────┼─────────────────────────────
  Primary Focus      │ Core Foundation,     │ Real Society ERP          │ Physical Booth Kiosk,
                     │ Atomic Cast &        │ Integration, UDS          │ Concurrent Hybrid Engine &
                     │ Crypto Receipts      │ Weighting & Portal UI     │ VVPAT Thermal Audit Slips
  App Scope          │ consensus (Core)     │ society_erp +             │ consensus (Desk Console,
                     │                      │ consensus bridge          │ Kiosk UI, Booth Engine)
  Test Environment   │ erptest.local        │ kvc3-test.local /         │ kvc3.local /
                     │                      │ kvc3.local                │ Polling Station Hardware
  Voter Access Mode  │ Simulated Voter API  │ Resident Web Portal &     │ Web Portal, Bot &
                     │                      │ Bot Initiation Links      │ Officer-Issued Booth PIN
  Receipt Handling   │ Signed PDF Download  │ Signed PDF & Portal       │ Thermal Slip (VVPAT) +
                     │                      │ Local Storage Cache       │ Online Signed PDF
  Key Accomplishment │ Atomic Cast & pyHanko│ Stages 1 & 2 done;        │ Dual-mode physical/digital
                     │ Digital Signatures   │ 1,221 units mapped;       │ polling on same roll with
                     │                      │ Omnichannel Bot live      │ zero voter identity leaks
  Current Status     │ Formally Accepted    │ Stages 1 & 2 Done;        │ Completed & Verified
                     │                      │ Executing Stage 3 Dry Run │ (All 17 tests passing)
