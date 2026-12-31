(() => {
    const root = document.getElementById("consensus-voter");
    if (!root) return;

    const $ = (id) => document.getElementById(id);
    const state = {
        polls: [],
        activePoll: null,
        activeEligibility: null,
        selectedOption: null,
        verifiedOtp: false,
        key: null,
        receiptAvailable: false,
        changingVote: false,
        currentOptionKey: null,
        currentOptionLabel: null,
        currentRevision: null,
        currentTab: "active",
    };

    const call = (method, args = {}, quiet = false) =>
        frappe.call({
            method: "consensus.api.voting." + method,
            args,
            type: ["list_my_polls", "get_poll_options", "public_poll_results", "public_ballot_register"].includes(method) ? "GET" : "POST",
            quiet,
            error: quiet ? () => {} : undefined,
        }).then((r) => (r ? r.message : null));

    const message = (text, good = false) => {
        const node = $("consensus-message");
        if (!node) return;
        node.textContent = text;
        node.className = "alert " + (good ? "alert-success" : "alert-warning");
        node.hidden = false;
    };

    const clearMessage = () => {
        const node = $("consensus-message");
        if (node) node.hidden = true;
    };

    const computeSha256 = async (text) => {
        if (!window.crypto || !window.crypto.subtle) return null;
        try {
            const buffer = new TextEncoder().encode(text);
            const digest = await crypto.subtle.digest("SHA-256", buffer);
            return Array.from(new Uint8Array(digest))
                .map((b) => b.toString(16).padStart(2, "0"))
                .join("");
        } catch (e) {
            console.error("SHA-256 error:", e);
            return null;
        }
    };

    const getIdempotencyKey = (poll, eligName) => {
        const user = frappe.session ? frappe.session.user : "guest";
        const storageKey = `consensus-idem:${user}:${poll}${eligName ? ":" + eligName : ""}`;
        let value = localStorage.getItem(storageKey) || sessionStorage.getItem(storageKey);
        if (!value) {
            const bytes = crypto.getRandomValues(new Uint8Array(32));
            value = btoa(String.fromCharCode(...bytes)).replaceAll("+", "-").replaceAll("/", "_").replaceAll("=", "");
            localStorage.setItem(storageKey, value);
            sessionStorage.setItem(storageKey, value);
        } else {
            // Ensure synced across both storages
            localStorage.setItem(storageKey, value);
        }
        return value;
    };

    const getStoredKey = (poll, eligName) => {
        const user = frappe.session ? frappe.session.user : "guest";
        const storageKey = `consensus-idem:${user}:${poll}${eligName ? ":" + eligName : ""}`;
        return localStorage.getItem(storageKey) || sessionStorage.getItem(storageKey);
    };

    const generateFreshKey = () => {
        const bytes = crypto.getRandomValues(new Uint8Array(32));
        return btoa(String.fromCharCode(...bytes)).replaceAll("+", "-").replaceAll("/", "_").replaceAll("=", "");
    };

    const setStoredKey = (poll, eligName, value) => {
        const user = frappe.session ? frappe.session.user : "guest";
        const storageKey = `consensus-idem:${user}:${poll}${eligName ? ":" + eligName : ""}`;
        localStorage.setItem(storageKey, value);
        sessionStorage.setItem(storageKey, value);
        return value;
    };

    const formatDate = (dateStr) => {
        if (!dateStr) return "N/A";
        try {
            const d = new Date(dateStr);
            return isNaN(d.getTime()) ? dateStr : d.toLocaleDateString(undefined, { year: "numeric", month: "short", day: "numeric", hour: "2-digit", minute: "2-digit" });
        } catch (_) {
            return dateStr;
        }
    };

    function initTabs() {
        const tabActive = $("tab-btn-active");
        const tabClosed = $("tab-btn-closed");
        const paneActive = $("tab-pane-active");
        const paneClosed = $("tab-pane-closed");

        tabActive?.addEventListener("click", (e) => {
            e.preventDefault();
            state.currentTab = "active";
            tabActive.classList.add("active");
            tabClosed.classList.remove("active");
            paneActive.hidden = false;
            paneClosed.hidden = true;
        });

        tabClosed?.addEventListener("click", (e) => {
            e.preventDefault();
            state.currentTab = "closed";
            tabClosed.classList.add("active");
            tabActive.classList.remove("active");
            paneClosed.hidden = false;
            paneActive.hidden = true;
        });

        $("btn-back-to-polls")?.addEventListener("click", () => {
            $("consensus-poll-detail").hidden = true;
            $("polls-tabs-container").hidden = false;
            clearMessage();
            // Update browser URL without reload
            window.history.pushState({}, "", "/consensus-vote");
        });
    }

    function renderPollsList() {
        const activeContainer = $("active-polls-list");
        const closedContainer = $("closed-polls-list");
        const activeEmpty = $("active-empty-message");
        const closedEmpty = $("closed-empty-message");

        activeContainer.replaceChildren();
        closedContainer.replaceChildren();

        const activePolls = state.polls.filter((p) => p.status !== "Closed");
        const closedPolls = state.polls.filter((p) => p.status === "Closed");

        $("active-badge").textContent = activePolls.length;
        $("closed-badge").textContent = closedPolls.length;

        activeEmpty.hidden = activePolls.length > 0;
        closedEmpty.hidden = closedPolls.length > 0;

        activePolls.forEach((poll) => {
            activeContainer.appendChild(createPollCard(poll, true));
        });

        closedPolls.forEach((poll) => {
            closedContainer.appendChild(createPollCard(poll, false));
        });
    }

    function createPollCard(poll, isActive) {
        const col = document.createElement("div");
        col.className = "col-md-6 col-lg-6 mb-3";

        const isVoted = poll.eligibility_status === "Voted";
        const statusBadgeClass = poll.status === "Open" ? "badge-success bg-success text-white" : (poll.status === "Scheduled" ? "badge-info bg-info text-white" : "badge-secondary bg-secondary text-white");

        // Determine participation badge based on poll status
        let participationBadge = "";
        if (isVoted) {
            participationBadge = `<span class="badge badge-success bg-success text-white px-2 py-1 font-weight-bold">✅ Voted</span>`;
        } else if (poll.status === "Open") {
            participationBadge = `<span class="badge badge-primary bg-primary text-white px-2 py-1 font-weight-bold">🗳️ Ready to Vote</span>`;
        } else if (poll.status === "Closed") {
            participationBadge = `<span class="badge badge-warning bg-warning text-dark px-2 py-1 font-weight-bold">⏳ Not Voted</span>`;
        } else {
            participationBadge = `<span class="badge badge-secondary bg-secondary text-white px-2 py-1">${poll.status}</span>`;
        }

        let actionBtnText = "Cast Vote →";
        let actionBtnClass = "btn-primary";
        if (isVoted) {
            actionBtnText = "View Participation & Receipt →";
            actionBtnClass = "btn-outline-success";
        }
        if (!isActive) {
            actionBtnText = "View Certified Results & Audit Register →";
            actionBtnClass = "btn-outline-primary";
        }

        col.innerHTML = `
            <div class="card h-100 shadow-sm poll-card border ${isActive && !isVoted && poll.status === "Open" ? "border-primary" : ""}" style="border-radius: 10px;">
                <div class="card-body d-flex flex-column justify-content-between p-3">
                    <div>
                        <div class="d-flex justify-content-between align-items-center mb-2">
                            <span class="badge ${statusBadgeClass} text-uppercase px-2 py-1">${poll.status}</span>
                            ${participationBadge}
                        </div>
                        <h5 class="card-title text-dark font-weight-bold mb-2">
                            ${poll.frozen_title || poll.title}
                        </h5>
                        <div class="small text-muted mb-3">
                            <div class="mb-1">🏠 <strong>Unit / Flat:</strong> <span class="badge badge-light border text-dark">${poll.context_ref || "General Allocation"}</span></div>
                            <div class="mb-1">⚖️ <strong>Voting Weight:</strong> ${parseFloat(poll.voting_weight || 1.0).toFixed(3)}</div>
                            <div>📅 <strong>Window:</strong> ${formatDate(poll.starts_at)} – ${formatDate(poll.ends_at)}</div>
                        </div>
                    </div>
                    <div class="pt-2 border-top">
                        <button type="button" class="btn btn-block btn-sm ${actionBtnClass} font-weight-bold open-poll-btn" data-poll="${poll.poll}" data-elig="${poll.eligibility_name}">
                            ${actionBtnText}
                        </button>
                    </div>
                </div>
            </div>
        `;

        col.querySelector(".poll-card").addEventListener("click", () => {
            openPoll(poll.poll, poll.eligibility_name);
        });

        return col;
    }

    async function openPoll(pollName, eligName) {
        clearMessage();
        $("polls-tabs-container").hidden = true;
        $("consensus-poll-detail").hidden = false;

        const content = $("consensus-poll-content");
        content.innerHTML = `<div class="text-center py-5 text-muted"><div class="spinner-border text-primary spinner-border-sm mr-2"></div>Loading poll details…</div>`;

        try {
            const pollData = await call("get_poll_options", { poll_name: pollName });
            state.activePoll = pollData;
            state.activeEligibility = state.polls.find((p) => p.poll === pollName && (!eligName || p.eligibility_name === eligName)) || pollData.my_eligibility || null;

            const existingKey = state.activeEligibility ? getStoredKey(pollName, state.activeEligibility.name) : null;
            state.key = existingKey || (state.activeEligibility ? getIdempotencyKey(pollName, state.activeEligibility.name) : null);
            state.selectedOption = null;
            state.verifiedOtp = false;
            state.changingVote = false;
            state.currentOptionKey = null;
            state.currentOptionLabel = null;
            state.currentRevision = null;

            const isVoted = state.activeEligibility && (state.activeEligibility.status === "Voted" || state.activeEligibility.eligibility_status === "Voted");

            // Check if receipt is actually available (local session for Secret Ballot, server lookup for Open Ballot)
            state.receiptAvailable = false;
            if (isVoted && state.activeEligibility && (existingKey || pollData.ballot_privacy === "Open Ballot (Roll-Call)")) {
                try {
                    const rec = await call("recover", { poll_name: pollName, idempotency_key: existingKey || undefined, eligibility_name: state.activeEligibility.name }, true);
                    if (rec && rec.receipt_code) {
                        state.receiptAvailable = true;
                        if (pollData.ballot_privacy === "Open Ballot (Roll-Call)") {
                            state.currentOptionKey = rec.selected_option_key || null;
                            state.currentOptionLabel = rec.selected_option_label || null;
                            state.currentRevision = rec.revision || 1;
                        }
                    }
                } catch (_) {
                    state.receiptAvailable = false;
                }
            }

            // Update browser URL query param cleanly
            window.history.pushState({}, "", `/consensus-vote?poll=${encodeURIComponent(pollName)}`);

            renderPollDetail();
        } catch (err) {
            content.innerHTML = `<div class="alert alert-warning">${err.message}</div><button type="button" class="btn btn-outline-secondary btn-sm" onclick="location.href='/consensus-vote'">← Back to Polls List</button>`;
        }
    }

    function renderPollDetail() {
        const poll = state.activePoll;
        const elig = state.activeEligibility;
        const isVoted = elig?.status === "Voted" || elig?.eligibility_status === "Voted";
        const content = $("consensus-poll-content");

        const statusBadgeClass = poll.status === "Open" ? "badge-success" : (poll.status === "Scheduled" ? "badge-info" : "badge-secondary");

        let detailParticipationBadge = "";
        if (!elig) {
            detailParticipationBadge = `<span class="badge badge-secondary px-3 py-2 font-weight-bold" style="font-size: 14px;">Auditor View</span>`;
        } else if (isVoted) {
            detailParticipationBadge = `<span class="badge badge-success px-3 py-2 font-weight-bold" style="font-size: 14px;">✅ Participation Recorded</span>`;
        } else if (poll.status === "Open") {
            detailParticipationBadge = `<span class="badge badge-ready-to-vote px-3 py-2 font-weight-bold" style="font-size: 13px;">🗳️ Ready to Vote</span>`;
        } else if (poll.status === "Closed") {
            detailParticipationBadge = `<span class="badge badge-warning text-dark px-3 py-2 font-weight-bold" style="font-size: 14px;">⏳ Did Not Vote</span>`;
        } else {
            detailParticipationBadge = `<span class="badge badge-secondary px-3 py-2 font-weight-bold" style="font-size: 14px;">${poll.status}</span>`;
        }

        const isOpenBallot = poll.ballot_privacy === "Open Ballot (Roll-Call)";
        const canChangeVote = Boolean(poll.status === "Open" && isVoted && isOpenBallot && poll.allow_vote_change);
        const showVoteForm = Boolean(elig && poll.status === "Open" && (!isVoted || (canChangeVote && state.changingVote)));

        const turnoutBannerHtml = `
            <div class="alert alert-light border small d-flex justify-content-between align-items-center flex-wrap ${showVoteForm ? "mb-4" : "mb-0"}">
                <div>
                    <strong>🗳️ Turnout:</strong>
                    <span class="badge badge-info ml-1 font-weight-bold">${poll.turnout_percentage}%</span>
                </div>
                <div>
                    <strong>${poll.ballots_cast_count}</strong> Votes Cast of <strong>${poll.eligible_voter_count}</strong> Total Eligible Voters
                </div>
            </div>
        `;

        let html = "";
        const isApprovalVote = (() => {
            const text = `${state.currentOptionKey || ""} ${state.currentOptionLabel || ""}`.toLowerCase();
            if (!text.trim()) return false;
            if (/reject|against|abstain|oppose/.test(text)) return false;
            return /approve|in favour|in favor|yes/.test(text);
        })();

        const showSignedConfirmation = Boolean(
            isVoted && isOpenBallot && poll.enable_signed_confirmation && isApprovalVote
        );

        const prioritizeSignedConfirmation = Boolean(
            showSignedConfirmation && !state.changingVote
        );

        const pollHeaderCardHtml = `
            <div class="card shadow-sm border mb-3">
                <div class="card-body py-3">
                    <div class="poll-header-top">
                        <div class="poll-header-main">
                            <div class="mb-1">
                                <span class="badge ${statusBadgeClass} text-uppercase px-2 py-1">${poll.status}</span>
                                <span class="badge ${isOpenBallot ? "badge-info" : "badge-dark"} px-2 py-1 ml-1">${poll.ballot_privacy || "Secret Ballot"}</span>
                            </div>
                            <h2 class="h4 font-weight-bold text-primary poll-header-title">${poll.title}</h2>
                        </div>
                        <div class="flex-shrink-0">
                            ${detailParticipationBadge}
                        </div>
                    </div>

                    ${poll.description ? `<div class="text-muted small mb-3 border-left pl-3 py-1 bg-light">${poll.description}</div>` : ""}

                    <!-- Allocation Info Row -->
                    <div class="row bg-light rounded p-2 mx-0 ${showVoteForm ? "mb-0" : "mb-3"} border small">
                        <div class="col-sm-4 mb-1 mb-sm-0">
                            <strong>🏠 Allocated Unit:</strong> ${elig ? (elig.context_ref || "General") : "N/A (Auditor View)"}
                        </div>
                        <div class="col-sm-4 mb-1 mb-sm-0">
                            <strong>⚖️ Voting Weight:</strong> ${elig ? parseFloat(elig.voting_weight || 1.0).toFixed(3) : "N/A"}
                        </div>
                        <div class="col-sm-4">
                            <strong>📅 Closes On:</strong> ${formatDate(poll.ends_at)}
                        </div>
                    </div>

                    ${showVoteForm ? `
                        <div class="jump-to-vote-bar">
                            <div class="small font-weight-bold text-dark">
                                ${state.changingVote
                                    ? "✏️ You are updating your vote selection below."
                                    : "🗳️ Ready to cast your vote? Select your option in the ballot section below."}
                            </div>
                            <button type="button" id="btn-jump-to-vote" class="btn btn-sm btn-jump-to-vote">
                                ${state.changingVote ? "Go to Vote Options ↓" : "Cast Your Vote ↓"}
                            </button>
                        </div>
                    ` : turnoutBannerHtml}
                </div>
            </div>
        `;

        if (!prioritizeSignedConfirmation) {
            html += pollHeaderCardHtml;
        }

        // If viewing without voter allocation
        if (!elig) {
            html += `
                <div class="alert alert-light border text-muted small mb-4">
                    ℹ️ <strong>Auditor / Public View:</strong> Your account is not allocated to cast a vote in this poll. You are viewing the certified poll details, outcome, and published audit register.
                </div>
            `;
        } else if (poll.status === "Closed" && !isVoted) {
            html += `
                <div class="alert alert-light border text-muted small mb-4">
                    ⏳ <strong>Poll Closed:</strong> This poll has concluded. No participation was recorded for your account in this election.
                </div>
            `;
        }

        // Voting Options Card (if Open and not yet voted, OR changing vote in Open Ballot mode)
        if (showVoteForm) {
            html += `
                <div class="card voting-action-card mb-4" id="voting-action-box">
                    <div class="voting-action-header d-flex justify-content-between align-items-start flex-wrap">
                        <div>
                            <span class="voting-action-kicker">${state.changingVote ? "Updating Vote" : "Action Required • Cast Your Vote"}</span>
                            <h4 class="mb-0 font-weight-bold">${state.changingVote ? "Update Your Vote Selection" : "Select an Option & Cast Ballot"}</h4>
                        </div>
                        ${state.changingVote ? `<button type="button" id="btn-cancel-change-vote" class="btn btn-cancel-vote btn-sm mt-2 mt-sm-0">Cancel</button>` : ""}
                    </div>
                    <div class="voting-action-body">
                        ${state.changingVote ? `<div class="alert alert-warning small mb-3"><strong>Note:</strong> Updating your vote supersedes your previous selection and invalidates any previously downloaded PDF receipt. Please download the new receipt after confirming.</div>` : ""}
                        <div class="voting-step-prompt">
                            ${state.changingVote ? "Step 1: Choose your new option below:" : "Step 1: Choose one option below:"}
                        </div>
                        <div id="option-cards-container" class="mb-3" role="radiogroup" aria-label="Voting options">
                            ${poll.options.map((opt) => {
                                const isCurrent = Boolean(state.changingVote && state.currentOptionKey === opt.option_key);
                                return `
                                <div class="option-select-card ${isCurrent ? "is-disabled" : ""}" data-key="${opt.option_key}" ${isCurrent ? 'aria-disabled="true"' : ""}>
                                    <div class="d-flex align-items-center">
                                        <input type="radio" name="poll_option" id="opt_${opt.option_key}" value="${opt.option_key}" ${isCurrent ? "disabled" : ""}>
                                        <label for="opt_${opt.option_key}" class="mb-0 font-weight-bold flex-grow-1 option-select-label" style="cursor: ${isCurrent ? "not-allowed" : "pointer"};">
                                            <span>${opt.frozen_label || opt.option_label}</span>
                                            ${isCurrent ? `<span class="badge badge-secondary">Current Selection</span>` : ""}
                                        </label>
                                    </div>
                                    ${opt.description ? `<div class="small text-muted ml-4 mt-1">${opt.description}</div>` : ""}
                                </div>
                                `;
                            }).join("")}
                        </div>

                        ${poll.require_otp ? `
                            <div class="bg-light p-3 border rounded mb-3" id="otp-section">
                                <h6 class="font-weight-bold mb-2">Two-Factor Authentication Required</h6>
                                <p class="small text-muted mb-2">Choose your preferred channel to receive your 6-digit verification code before casting:</p>
                                
                                <div class="d-flex flex-wrap gap-2 mb-3" id="otp-channel-selector">
                                    ${poll.allow_email_auth !== false ? `
                                        <div class="custom-control custom-radio custom-control-inline mr-3">
                                            <input type="radio" id="channel_email" name="otp_channel" value="email" class="custom-control-input" checked>
                                            <label class="custom-control-label small font-weight-bold" for="channel_email">✉️ Registered Email</label>
                                        </div>
                                    ` : ""}
                                    ${poll.allow_telegram_auth ? `
                                        <div class="custom-control custom-radio custom-control-inline mr-3">
                                            <input type="radio" id="channel_telegram" name="otp_channel" value="telegram" class="custom-control-input" ${poll.allow_email_auth === false ? "checked" : ""}>
                                            <label class="custom-control-label small font-weight-bold" for="channel_telegram">
                                                ✈️ Telegram Bot ${poll.telegram_bot_username ? `(${poll.telegram_bot_username})` : ""}
                                            </label>
                                        </div>
                                    ` : ""}
                                    ${poll.allow_whatsapp_auth ? `
                                        <div class="custom-control custom-radio custom-control-inline mr-3">
                                            <input type="radio" id="channel_whatsapp" name="otp_channel" value="whatsapp" class="custom-control-input">
                                            <label class="custom-control-label small font-weight-bold" for="channel_whatsapp">
                                                💬 WhatsApp ${poll.whatsapp_bot_number ? `(${poll.whatsapp_bot_number})` : ""}
                                            </label>
                                        </div>
                                    ` : ""}
                                    ${poll.allow_sms_auth ? `
                                        <div class="custom-control custom-radio custom-control-inline">
                                            <input type="radio" id="channel_sms" name="otp_channel" value="sms" class="custom-control-input">
                                            <label class="custom-control-label small font-weight-bold" for="channel_sms">📱 SMS</label>
                                        </div>
                                    ` : ""}
                                </div>

                                ${poll.allow_telegram_auth && poll.telegram_bot_username ? `
                                    <div class="mb-2" id="telegram-helper-box" style="display: none;">
                                        <a href="https://t.me/${poll.telegram_bot_username.replace('@', '')}" target="_blank" rel="noopener" class="btn btn-outline-info btn-xs py-1 px-2 font-weight-bold">
                                            ↗ Open @${poll.telegram_bot_username.replace('@', '')} in Telegram
                                        </a>
                                    </div>
                                ` : ""}

                                <div class="form-inline mb-2">
                                    <button type="button" id="btn-send-otp" class="btn btn-outline-primary btn-sm mr-2">Send Verification Code</button>
                                    <input type="text" id="otp-input" class="form-control form-control-sm mr-2" placeholder="Enter 6-digit code" inputmode="numeric" style="max-width: 160px;">
                                    <button type="button" id="btn-verify-otp" class="btn btn-secondary btn-sm">Verify Code</button>
                                </div>
                                <div id="otp-status" class="small"></div>
                            </div>
                        ` : ""}

                        <div id="voting-inline-message" class="alert alert-warning small mb-3" hidden></div>

                        <button type="button" id="btn-submit-vote" class="btn btn-cast-vote btn-lg btn-block" ${poll.require_otp ? "disabled" : ""}>
                            ${state.changingVote ? "Review and Update Vote →" : (isOpenBallot ? "Review and Cast Roll-Call Vote →" : "Review and Cast Anonymous Vote →")}
                        </button>
                    </div>
                </div>
                ${turnoutBannerHtml}
            `;
        }

        // Already Voted & Download Receipt Section
        if (isVoted) {
            const participationCardHtml = `
                <div class="card shadow-sm border mb-4 border-success">
                    <div class="card-body">
                        <div class="d-flex align-items-center mb-3 justify-content-between flex-wrap">
                            <div class="d-flex align-items-center">
                                <span class="mr-2" style="font-size: 24px;">✅</span>
                                <div>
                                    <h5 class="mb-0 text-success font-weight-bold">Your Participation Has Been Recorded</h5>
                                    <div class="small text-muted">
                                        ${isOpenBallot
                                            ? `Recorded in the Open Ballot (Roll-Call) register${state.currentOptionLabel ? ` • Current Selection: <strong>${frappe.utils.escape_html(state.currentOptionLabel)}</strong>` : ""}${state.currentRevision && state.currentRevision > 1 ? ` (Rev ${state.currentRevision})` : ""}.`
                                            : "Your vote is securely and anonymously logged into the cryptographic ballot register."}
                                    </div>
                                </div>
                            </div>
                            ${canChangeVote && !state.changingVote ? `
                                <button type="button" id="btn-start-change-vote" class="btn btn-outline-warning btn-sm font-weight-bold mt-2 mt-sm-0">
                                    ✏️ Change My Vote
                                </button>
                            ` : ""}
                        </div>

                        ${state.receiptAvailable ? `
                            <!-- Receipt available in this device session -->
                            <div class="mb-3 d-flex flex-wrap" style="gap: 8px;">
                                <button type="button" id="btn-download-receipt-live" class="btn btn-outline-success font-weight-bold">
                                    📥 Download Cryptographically Signed Receipt (PDF)
                                </button>
                            </div>
                            ${isOpenBallot ? `
                                <div class="alert alert-info border small mb-0">
                                    <strong>ℹ️ Digitally Signed Receipt Available:</strong><br>
                                    This is an Open Ballot (Roll-Call) poll. You can download your digitally signed PDF receipt from any logged-in device.
                                    ${canChangeVote ? "<br><br>If you change your vote before the poll closes, any previously downloaded receipt is superseded &mdash; please download the updated receipt." : ""}
                                </div>
                            ` : `
                                <div class="alert alert-info border small mb-0">
                                    <strong>ℹ️ Signed Receipt Verified in Device Session:</strong><br>
                                    To guarantee 100% voter privacy, the application database contains zero relational links or foreign keys connecting your voter identity to your cast ballot. Your signed receipt and verification keys are held in your local browser session.
                                    <br><br>
                                    <strong>Receipt download is available only from this voter device (while browser session storage is preserved) and cannot be retrieved or regenerated from the Application Server subsequently.</strong>
                                    Please download and save your digitally signed receipt now for your records.
                                </div>
                            `}
                        ` : `
                            <!-- Receipt NOT available in this device session/cache -->
                            <div class="alert alert-secondary border small mb-0">
                                <strong>⚠️ Receipt Not Found in Browser / Device Cache:</strong><br>
                                As per privacy design, no voter-to-ballot link is maintained on the application server. Your signed receipt was stored solely in the local browser session where the vote was originally cast.
                                <br><br>
                                <strong>Because this session is not present on this device (due to cache clearing, private window closure, or accessing from a different device), the receipt cannot be retrieved or regenerated from the Application Server.</strong>
                            </div>
                        `}
                    </div>
                </div>
            `;

            const signedConfirmationCardHtml = showSignedConfirmation ? `
                <div class="card shadow border-primary mb-4" id="signed-confirmation-card" style="border-width: 2px;">
                    <div class="card-header d-flex justify-content-between align-items-center flex-wrap" style="background:#eff6ff; border-bottom: 1px solid #bfdbfe;">
                        <h5 class="mb-0 font-weight-bold" style="color:#1e3a8a;">✍️ Signed Approval Confirmation</h5>
                        <span id="sc-status-badge" class="badge badge-secondary px-2 py-1">Loading…</span>
                    </div>
                    <div class="card-body" id="signed-confirmation-body">
                        <div class="text-muted small">Loading confirmation status…</div>
                    </div>
                </div>
            ` : "";

            if (prioritizeSignedConfirmation) {
                html += signedConfirmationCardHtml;
                html += participationCardHtml;
                html += `
                    <details class="card shadow-sm border mb-4" id="poll-details-collapsed">
                        <summary class="card-header bg-light font-weight-bold text-primary" style="cursor:pointer; list-style:none;">
                            📋 Show Poll Details, Bye-Laws Info &amp; Turnout (${frappe.utils.escape_html(poll.title || "")})
                        </summary>
                        <div class="card-body p-2">
                            ${pollHeaderCardHtml}
                        </div>
                    </details>
                `;
            } else {
                html += participationCardHtml;
                html += signedConfirmationCardHtml;
            }
        }

        // Section: Associated Electorate & Voter Roll (Single unified button taking to publication with back link to poll)
        // Hidden when mid-poll eligibility amendments are enabled so voters aren't confused by the frozen baseline roll
        if (!poll.allow_eligibility_amendments && (poll.approved_publication_id || poll.publication_info)) {
            const pub = poll.publication_info || {};
            const pubId = poll.approved_publication_id || pub.name;
            html += `
                <div class="card shadow-sm border mb-4">
                    <div class="card-header bg-light d-flex justify-content-between align-items-center">
                        <h5 class="mb-0 text-dark font-weight-bold">📋 Associated Electorate Roll & Certification</h5>
                        <span class="badge badge-info px-2 py-1">${pub.status || "Approved"}</span>
                    </div>
                    <div class="card-body">
                        <div class="d-flex justify-content-between align-items-start flex-wrap mb-2">
                            <div>
                                <h6 class="font-weight-bold mb-1">${pub.title || pubId}</h6>
                                <div class="small text-muted mb-2">
                                    Publication Identifier: <code>${pubId}</code>
                                    ${pub.published_on ? ` • Published On: ${formatDate(pub.published_on)}` : ""}
                                    ${pub.approval_certified_on ? ` • Certified: ${formatDate(pub.approval_certified_on)}` : ""}
                                </div>
                            </div>
                        </div>

                        ${pub.electorate_content_hash ? `
                            <div class="bg-light p-2 rounded border small mb-3">
                                <div class="d-flex justify-content-between align-items-center mb-1">
                                    <strong>Certified Electorate Hash (SHA-256):</strong>
                                    <button type="button" class="btn btn-link btn-xs p-0 text-primary font-weight-bold" id="btn-toggle-verify-electorate">
                                        🔍 How to verify in online engine
                                    </button>
                                </div>
                                <code class="voting-receipt-code text-dark">${pub.electorate_content_hash}</code>
                                <div id="electorate-verify-box" class="mt-2 p-2 bg-white border rounded" hidden>
                                    <p class="small text-muted mb-2">
                                        <strong>Verify Electorate Roll in Public Online Tool:</strong><br>
                                        The approved electorate roll is sealed using a canonical JSON manifest. To verify without any Python code:
                                    </p>
                                    <ol class="small text-muted pl-3 mb-2">
                                        <li>Click the button below to view the certified publication manifest and records.</li>
                                        <li>Open an ad-free, open-source online hash engine such as CyberChef (by GCHQ): <a href="https://gchq.github.io/CyberChef/#recipe=SHA2(256,64)" target="_blank" rel="noopener" class="font-weight-bold">CyberChef (GCHQ) ↗</a>.</li>
                                        <li>Paste the canonical roll data into the tool to observe that the generated SHA-256 matches the certification hash above.</li>
                                    </ol>
                                </div>
                            </div>
                        ` : ""}

                        <div>
                            <a href="/resident/voting/provisional-electorate?publication=${encodeURIComponent(pubId)}&poll=${encodeURIComponent(poll.poll)}" class="btn btn-outline-primary btn-sm font-weight-bold">
                                📋 View Electorate Roll, Objections & Certified Publication →
                            </a>
                        </div>
                    </div>
                </div>
            `;
        }

        // Section: Official Certified Poll Results (For Closed Polls)
        if (poll.status === "Closed") {
            html += `
                <div class="card shadow-sm border mb-4" id="poll-results-card">
                    <div class="card-header bg-light d-flex justify-content-between align-items-center">
                        <h5 class="mb-0 text-primary font-weight-bold">📊 Official Poll Results & Outcome</h5>
                        <span class="badge badge-success px-2 py-1">Certified Outcome</span>
                    </div>
                    <div class="card-body" id="poll-results-body">
                        <div class="text-center py-3 text-muted"><div class="spinner-border text-primary spinner-border-sm mr-2"></div>Loading certified results…</div>
                    </div>
                </div>
            `;
        }

        // Section: Official Published Anonymous Register (For Closed Polls with register_published)
        if (poll.status === "Closed" && poll.register_published) {
            html += `
                <div class="card shadow-sm border mb-4" id="published-register-card">
                    <div class="card-header bg-light d-flex justify-content-between align-items-center">
                        <h5 class="mb-0 text-dark font-weight-bold">🗳️ Published Anonymous Ballot Register</h5>
                        <span class="badge badge-success px-2 py-1">Cryptographically Sealed</span>
                    </div>
                    <div class="card-body" id="published-register-body">
                        <div class="text-center py-3 text-muted"><div class="spinner-border text-primary spinner-border-sm mr-2"></div>Loading published register…</div>
                    </div>
                </div>
            `;
        }

        content.innerHTML = html;

        // Attach event handlers
        attachDetailHandlers(poll, isVoted);

        // Fetch results if poll is Closed
        if (poll.status === "Closed") {
            loadResults(poll.poll);
        }

        // Fetch register if published
        if (poll.status === "Closed" && poll.register_published) {
            loadRegister(poll.poll);
        }
    }

    function scrollToVotingBox() {
        const box = $("voting-action-box");
        if (!box) return;
        box.scrollIntoView({ behavior: "smooth", block: "center" });
        box.classList.remove("voting-highlight");
        void box.offsetWidth;
        box.classList.add("voting-highlight");
    }

    function showVotingInlineMessage(text) {
        const inline = $("voting-inline-message");
        if (inline) {
            inline.textContent = text;
            inline.hidden = false;
        }
        message(text, false);
    }

    function clearVotingInlineMessage() {
        const inline = $("voting-inline-message");
        if (inline) inline.hidden = true;
    }

    function attachDetailHandlers(poll, isVoted) {
        // Quick jump button in poll header
        $("btn-jump-to-vote")?.addEventListener("click", scrollToVotingBox);

        // Option selection
        const optionCards = document.querySelectorAll(".option-select-card");
        optionCards.forEach((card) => {
            card.addEventListener("click", () => {
                const radio = card.querySelector("input[type=radio]");
                if (!radio || radio.disabled) return;
                optionCards.forEach((c) => c.classList.remove("selected"));
                card.classList.add("selected");
                radio.checked = true;
                state.selectedOption = radio.value;
                clearVotingInlineMessage();
            });
        });

        // OTP channel radio change handler
        const channelRadios = document.querySelectorAll("input[name=otp_channel]");
        channelRadios.forEach((r) => {
            r.addEventListener("change", () => {
                const helper = $("telegram-helper-box");
                if (helper) {
                    helper.style.display = (r.value === "telegram" && r.checked) ? "block" : "none";
                }
            });
        });

        // OTP handlers
        const sendOtpBtn = $("btn-send-otp");
        if (sendOtpBtn) {
            sendOtpBtn.addEventListener("click", async () => {
                const statusNode = $("otp-status");
                statusNode.textContent = "Sending verification code…";
                statusNode.className = "small text-muted mt-1";
                const selectedChannel = document.querySelector("input[name=otp_channel]:checked")?.value || "email";
                try {
                    await call("send_otp", {
                        poll_name: poll.poll,
                        eligibility_name: state.activeEligibility?.name,
                        channel: selectedChannel,
                    });
                    statusNode.textContent = `✅ Verification code sent via ${selectedChannel.toUpperCase()}.`;
                    statusNode.className = "small text-success mt-1";
                } catch (e) {
                    statusNode.textContent = "❌ " + e.message;
                    statusNode.className = "small text-danger mt-1";
                }
            });
        }

        const verifyOtpBtn = $("btn-verify-otp");
        if (verifyOtpBtn) {
            verifyOtpBtn.addEventListener("click", async () => {
                const code = $("otp-input")?.value?.trim();
                const statusNode = $("otp-status");
                if (!code) {
                    statusNode.textContent = "Please enter the verification code.";
                    statusNode.className = "small text-warning mt-1";
                    return;
                }
                statusNode.textContent = "Verifying…";
                statusNode.className = "small text-muted mt-1";
                try {
                    await call("verify_otp", { poll_name: poll.poll, code, eligibility_name: state.activeEligibility?.name });
                    state.verifiedOtp = true;
                    statusNode.textContent = "✅ Verification complete. You may now submit your vote.";
                    statusNode.className = "small text-success mt-1";
                    $("btn-submit-vote").disabled = false;
                } catch (e) {
                    statusNode.textContent = "❌ " + e.message;
                    statusNode.className = "small text-danger mt-1";
                }
            });
        }

        // Change vote toggle buttons
        $("btn-start-change-vote")?.addEventListener("click", () => {
            state.changingVote = true;
            state.selectedOption = null;
            state.verifiedOtp = false;
            renderPollDetail();
            setTimeout(scrollToVotingBox, 50);
        });
        $("btn-cancel-change-vote")?.addEventListener("click", () => {
            state.changingVote = false;
            state.selectedOption = null;
            state.verifiedOtp = false;
            renderPollDetail();
        });

        // Cast or change vote
        const submitBtn = $("btn-submit-vote");
        if (submitBtn) {
            submitBtn.addEventListener("click", async () => {
                if (!state.selectedOption) {
                    showVotingInlineMessage("Please select an option above before casting your ballot.");
                    return;
                }
                if (poll.require_otp && !state.verifiedOtp) {
                    showVotingInlineMessage("Please verify your identity using the verification code first.");
                    return;
                }
                clearVotingInlineMessage();

                const isOpenBallot = poll.ballot_privacy === "Open Ballot (Roll-Call)";
                const isChange = Boolean(state.changingVote && isOpenBallot && poll.allow_vote_change);
                const selectedLabel = poll.options.find((o) => o.option_key === state.selectedOption)?.frozen_label || state.selectedOption;
                const confirmText = isChange
                    ? `Confirm changing your vote to:\n\n"${selectedLabel}"\n\nYour previous selection and PDF receipt will be superseded. Proceed?`
                    : (isOpenBallot && poll.allow_vote_change
                        ? `Confirm your vote for:\n\n"${selectedLabel}"\n\nProceed?`
                        : `Confirm your vote for:\n\n"${selectedLabel}"\n\nOnce cast, your vote is recorded anonymously in the sealed register and cannot be changed. Proceed?`);
                const confirmed = window.confirm(confirmText);
                if (!confirmed) return;

                submitBtn.disabled = true;
                submitBtn.textContent = isChange ? "Updating Vote…" : (isOpenBallot ? "Submitting Roll-Call Vote…" : "Submitting Anonymous Ballot…");

                try {
                    if (isChange) {
                        const newKey = generateFreshKey();
                        const result = await call("change_vote", {
                            poll_name: poll.poll,
                            option_key: state.selectedOption,
                            idempotency_key: newKey,
                            eligibility_name: state.activeEligibility?.name,
                        });
                        if (state.activeEligibility) {
                            setStoredKey(poll.poll, state.activeEligibility.name, newKey);
                        }
                        state.key = newKey;
                        state.changingVote = false;
                        state.currentOptionKey = state.selectedOption;
                        state.currentOptionLabel = result?.selected_option_label || selectedLabel;
                        state.currentRevision = result?.revision || (state.currentRevision || 1) + 1;
                        state.receiptAvailable = true;
                        message("Your vote has been updated successfully. Your previous PDF receipt is now superseded — please download your new signed receipt below.", true);
                        renderPollDetail();
                        return;
                    }

                    await call("cast", {
                        poll_name: poll.poll,
                        option_key: state.selectedOption,
                        idempotency_key: state.key,
                        eligibility_name: state.activeEligibility?.name,
                    });

                    // Update local state
                    if (state.activeEligibility) {
                        state.activeEligibility.status = "Voted";
                        state.activeEligibility.eligibility_status = "Voted";
                    }
                    const storedPoll = state.polls.find((p) => p.poll === poll.poll && p.eligibility_name === state.activeEligibility?.name);
                    if (storedPoll) {
                        storedPoll.status = "Voted";
                        storedPoll.eligibility_status = "Voted";
                    }

                    if (isOpenBallot) {
                        state.currentOptionKey = state.selectedOption;
                        state.currentOptionLabel = selectedLabel;
                        state.currentRevision = 1;
                    }
                    state.receiptAvailable = true;
                    message(
                        isOpenBallot
                            ? "Your roll-call vote has been recorded successfully. You can download your signed receipt below."
                            : "Your anonymous vote has been recorded successfully. You can download your signed receipt below.",
                        true
                    );
                    renderPollDetail();
                } catch (e) {
                    submitBtn.disabled = false;
                    submitBtn.textContent = isChange ? "Review and Update Vote →" : (isOpenBallot ? "Review and Cast Roll-Call Vote →" : "Review and Cast Anonymous Vote →");
                    showVotingInlineMessage(e.message);
                }
            });
        }

        // Electorate verify toggle
        $("btn-toggle-verify-electorate")?.addEventListener("click", () => {
            const box = $("electorate-verify-box");
            if (box) box.hidden = !box.hidden;
        });

        // Receipt download button
        const receiptBtn = $("btn-download-receipt-live");
        if (receiptBtn) {
            receiptBtn.addEventListener("click", () => downloadReceiptPdf(poll.poll, state.key, state.activeEligibility?.name));
        }

        // Signed Approval Confirmation (Option A + Option B)
        if ($("signed-confirmation-card")) {
            loadSignedConfirmation(poll.poll, state.activeEligibility?.name);
        }
    }

    async function downloadBlankApprovalPdf(pollName, eligName) {
        try {
            const url = `/api/method/consensus.api.voting.download_blank_approval_pdf?poll_name=${encodeURIComponent(pollName)}${eligName ? `&eligibility_name=${encodeURIComponent(eligName)}` : ""}`;
            const response = await fetch(url, { method: "GET" });
            if (!response.ok) throw new Error("Could not download blank approval form.");
            const blob = await response.blob();
            const objUrl = URL.createObjectURL(blob);
            const a = document.createElement("a");
            a.href = objUrl;
            a.download = `Approval-Form-${pollName}.pdf`;
            a.click();
            URL.revokeObjectURL(objUrl);
        } catch (e) {
            message(e.message);
        }
    }

    function loadSignedConfirmation(pollName, eligName) {
        const body = $("signed-confirmation-body");
        const badge = $("sc-status-badge");
        if (!body) return;
        frappe.call({
            method: "consensus.api.voting.get_signed_confirmation_status",
            type: "GET",
            args: { poll_name: pollName, eligibility_name: eligName || "" },
            quiet: true,
            callback: (r) => {
                const data = r.message || {};
                const rec = data.confirmation;
                const canReset = Boolean(data.can_reset);
                const declText = data.declaration_text || "";
                if (badge) {
                    if (rec) {
                        badge.className = rec.status === "Verified"
                            ? "badge badge-success px-2 py-1"
                            : (rec.status === "Rejected" ? "badge badge-danger px-2 py-1" : "badge badge-info px-2 py-1");
                        badge.textContent = `${rec.status} (${rec.submission_method})`;
                    } else {
                        badge.className = "badge badge-warning px-2 py-1";
                        badge.textContent = "Pending Signature";
                    }
                }
                renderSignedConfirmationBody(body, pollName, eligName, declText, rec, canReset);
            },
            error: () => {
                body.innerHTML = `<div class="text-danger small">Could not load signed confirmation panel.</div>`;
            }
        });
    }

    function renderSignedConfirmationBody(body, pollName, eligName, declText, rec, canReset = false) {
        const esc = frappe.utils.escape_html;
        let existingHtml = "";
        if (rec) {
            const genUrl = `/api/method/consensus.api.voting.download_signed_approval_pdf?poll_name=${encodeURIComponent(pollName)}${eligName ? `&eligibility_name=${encodeURIComponent(eligName)}` : ""}&kind=generated`;
            const upUrl = `/api/method/consensus.api.voting.download_signed_approval_pdf?poll_name=${encodeURIComponent(pollName)}${eligName ? `&eligibility_name=${encodeURIComponent(eligName)}` : ""}&kind=uploaded`;
            existingHtml = `
                <div class="alert alert-success border small mb-3">
                    <div class="d-flex justify-content-between align-items-center flex-wrap">
                        <div>
                            <strong>Confirmation Recorded:</strong> ${esc(rec.name)} &bull; Method: <strong>${esc(rec.submission_method)}</strong>
                            ${rec.submitted_on ? ` &bull; ${esc(String(rec.submitted_on).slice(0, 19))}` : ""}
                            ${rec.remarks ? `<div class="mt-1 text-dark">Remarks: ${esc(rec.remarks)}</div>` : ""}
                        </div>
                        <div class="mt-2 mt-sm-0 d-flex flex-wrap" style="gap:6px;">
                            ${rec.generated_approval_pdf ? `<a href="${genUrl}" class="btn btn-sm btn-success font-weight-bold" target="_blank">📥 Download Signed PDF</a>` : ""}
                            ${rec.uploaded_signed_pdf ? `<a href="${upUrl}" class="btn btn-sm btn-outline-success font-weight-bold" target="_blank">📥 View Uploaded PDF</a>` : ""}
                        </div>
                    </div>
                    ${rec.signature_image ? `
                        <div class="mt-2 bg-white p-2 border rounded d-inline-block">
                            <div class="text-muted mb-1" style="font-size:11px;">Saved signature image:</div>
                            <img src="${esc(rec.signature_image)}" alt="Saved signature" style="max-height:60px; max-width:240px;">
                        </div>
                    ` : ""}
                </div>
            `;
        }

        const isSubmitted = Boolean(
            rec && rec.status !== "Rejected" && (rec.generated_approval_pdf || rec.uploaded_signed_pdf)
        );

        if (isSubmitted) {
            body.innerHTML = `
                ${existingHtml}
                <div class="d-flex justify-content-between align-items-center flex-wrap" style="gap:8px;">
                    <div class="text-muted small">
                        ${canReset
                            ? "Need to replace your signature or uploaded form? Reset it to upload a fresh copy."
                            : "Your signed approval confirmation has been verified and locked."}
                    </div>
                    ${canReset ? `
                        <button type="button" class="btn btn-outline-danger btn-sm font-weight-bold" id="sc-btn-reset">
                            🔄 Reset Signature / Form
                        </button>
                    ` : ""}
                </div>
                <div id="sc-inline-msg" class="mt-3"></div>
            `;
            $("sc-btn-reset")?.addEventListener("click", async () => {
                const confirmed = window.confirm(
                    "Reset your uploaded signature and approval form?\n\n" +
                    "You will be able to upload a fresh signature or signed PDF."
                );
                if (!confirmed) return;
                const btn = $("sc-btn-reset");
                btn.disabled = true;
                try {
                    await call("reset_signed_confirmation", {
                        poll_name: pollName,
                        eligibility_name: eligName || "",
                    });
                    loadSignedConfirmation(pollName, eligName);
                } catch (e) {
                    btn.disabled = false;
                    const box = $("sc-inline-msg");
                    if (box) {
                        box.innerHTML = `<div class="alert alert-danger py-2 small mb-0">${esc(e.message || "Failed to reset signature/form.")}</div>`;
                    }
                }
            });
            return;
        }

        body.innerHTML = `
            ${existingHtml}
            <p class="small text-muted mb-3">
                You may submit your confirmation either by <strong>uploading a signature image</strong> (recommended — generates a clean approval PDF and signature PNG) or by <strong>downloading, printing, signing, and uploading the PDF</strong>.
            </p>
            <div class="bg-light border rounded p-2 small mb-3">
                <strong>Declaration:</strong> ${esc(declText)}
            </div>
            <div class="mb-3">
                <div class="btn-group btn-group-sm" role="group">
                    <button type="button" class="btn btn-primary active" id="sc-tab-online">✍️ Option A: Upload Signature Image</button>
                    <button type="button" class="btn btn-outline-primary" id="sc-tab-pdf">📄 Option B: Upload Signed PDF</button>
                </div>
            </div>

            <div class="form-check mb-3">
                <input class="form-check-input" type="checkbox" id="sc-consent-check">
                <label class="form-check-label small font-weight-bold" for="sc-consent-check">
                    I have read and accept the approval declaration above.
                </label>
            </div>

            <div id="sc-panel-online">
                <label class="small font-weight-bold mb-1 d-block">Upload a clear photo/scan of your signature (PNG/JPG):</label>
                <div class="d-flex flex-wrap align-items-center" style="gap:8px;">
                    <input type="file" id="sc-sig-image-input" accept="image/png,image/jpeg,image/webp" class="form-control-file form-control-sm sc-requires-consent" style="max-width:260px; opacity:0.55; cursor:not-allowed;" aria-disabled="true">
                    <button type="button" class="btn btn-success btn-sm font-weight-bold sc-requires-consent" id="sc-btn-submit-image" style="opacity:0.55; cursor:not-allowed;" aria-disabled="true">Upload Signature &amp; Generate Approval PDF</button>
                </div>
            </div>

            <div id="sc-panel-pdf" hidden>
                <div class="mb-2">
                    <button type="button" class="btn btn-primary font-weight-bold shadow-sm" id="sc-btn-dl-blank-inline" style="background:#1d4ed8; border-color:#1d4ed8; color:#fff; padding:9px 16px; font-size:14px; border-radius:6px;">
                        📄 Step 1: Download Approval Form for Signature (PDF)
                    </button>
                </div>
                <div class="small text-muted mb-2">Step 2: Print the form, sign inside the marked box in dark blue/black ink, and scan as PDF.</div>
                <div class="d-flex flex-wrap align-items-center" style="gap:8px;">
                    <input type="file" id="sc-pdf-input" accept="application/pdf" class="form-control-file form-control-sm sc-requires-consent" style="max-width:260px; opacity:0.55; cursor:not-allowed;" aria-disabled="true">
                    <button type="button" class="btn btn-success btn-sm font-weight-bold sc-requires-consent" id="sc-btn-upload-pdf" style="opacity:0.55; cursor:not-allowed;" aria-disabled="true">Step 3: Upload Signed PDF</button>
                </div>
            </div>

            <div id="sc-inline-msg" class="mt-3"></div>
        `;

        const showScMsg = (text, ok = false) => {
            const box = $("sc-inline-msg");
            if (box) box.innerHTML = `<div class="alert ${ok ? "alert-success" : "alert-danger"} py-2 small mb-0">${esc(text)}</div>`;
        };

        // Enable / dim browse & upload controls based on consent checkbox
        const consentCheck = $("sc-consent-check");
        const syncConsentState = () => {
            const accepted = Boolean(consentCheck?.checked);
            body.querySelectorAll(".sc-requires-consent").forEach((el) => {
                el.style.opacity = accepted ? "1" : "0.55";
                el.style.cursor = accepted ? "pointer" : "not-allowed";
                el.setAttribute("aria-disabled", accepted ? "false" : "true");
            });
            if (accepted) {
                const box = $("sc-inline-msg");
                if (box && box.textContent.includes("accept the approval declaration")) {
                    box.innerHTML = "";
                }
            }
        };
        consentCheck?.addEventListener("change", syncConsentState);
        syncConsentState();

        // Intercept file picker clicks before consent is checked so user gets a clear message
        ["sc-sig-image-input", "sc-pdf-input"].forEach((id) => {
            $(id)?.addEventListener("click", (e) => {
                if (!consentCheck?.checked) {
                    e.preventDefault();
                    showScMsg("Please accept the approval declaration checkbox above before choosing a file.");
                }
            });
        });

        // Tab toggles
        const tabOnline = $("sc-tab-online");
        const tabPdf = $("sc-tab-pdf");
        const panelOnline = $("sc-panel-online");
        const panelPdf = $("sc-panel-pdf");
        tabOnline?.addEventListener("click", () => {
            tabOnline.classList.add("btn-primary", "active");
            tabOnline.classList.remove("btn-outline-primary");
            tabPdf.classList.remove("btn-primary", "active");
            tabPdf.classList.add("btn-outline-primary");
            panelOnline.hidden = false;
            panelPdf.hidden = true;
        });
        tabPdf?.addEventListener("click", () => {
            tabPdf.classList.add("btn-primary", "active");
            tabPdf.classList.remove("btn-outline-primary");
            tabOnline.classList.remove("btn-primary", "active");
            tabOnline.classList.add("btn-outline-primary");
            panelPdf.hidden = false;
            panelOnline.hidden = true;
        });

        $("sc-btn-dl-blank-inline")?.addEventListener("click", () => downloadBlankApprovalPdf(pollName, eligName));

        // Submit uploaded signature image
        $("sc-btn-submit-image")?.addEventListener("click", async () => {
            if (!$("sc-consent-check")?.checked) {
                return showScMsg("Please accept the approval declaration checkbox first.");
            }
            const file = $("sc-sig-image-input")?.files?.[0];
            if (!file) return showScMsg("Please choose a signature image file first.");
            const btn = $("sc-btn-submit-image");
            btn.disabled = true;
            const reader = new FileReader();
            reader.onload = async () => {
                try {
                    await call("submit_signature_confirmation", {
                        poll_name: pollName,
                        eligibility_name: eligName || "",
                        method: "Image Upload",
                        consent_accepted: 1,
                        signature_data: reader.result,
                    });
                    showScMsg("Signature image saved and signed Approval PDF generated!", true);
                    loadSignedConfirmation(pollName, eligName);
                } catch (e) {
                    btn.disabled = false;
                    showScMsg(e.message || "Failed to upload signature image.");
                }
            };
            reader.readAsDataURL(file);
        });

        // Upload signed PDF (Option B)
        $("sc-btn-upload-pdf")?.addEventListener("click", async () => {
            if (!$("sc-consent-check")?.checked) {
                return showScMsg("Please accept the approval declaration checkbox first.");
            }
            const file = $("sc-pdf-input")?.files?.[0];
            if (!file) return showScMsg("Please select a signed PDF file to upload.");
            const btn = $("sc-btn-upload-pdf");
            btn.disabled = true;
            try {
                const fd = new FormData();
                fd.append("file", file);
                fd.append("poll_name", pollName);
                fd.append("eligibility_name", eligName || "");
                fd.append("consent_accepted", "1");
                const resp = await fetch("/api/method/consensus.api.voting.upload_signed_approval_pdf", {
                    method: "POST",
                    headers: { "X-Frappe-CSRF-Token": frappe.csrf_token },
                    body: fd,
                });
                const json = await resp.json();
                if (!resp.ok || json.exc) {
                    throw new Error(json._server_messages ? JSON.parse(JSON.parse(json._server_messages)[0]).message : "Upload failed.");
                }
                showScMsg("Signed PDF uploaded successfully!", true);
                loadSignedConfirmation(pollName, eligName);
            } catch (e) {
                btn.disabled = false;
                showScMsg(e.message || "Failed to upload signed PDF.");
            }
        });
    }

    async function downloadReceiptPdf(pollName, key, eligName) {
        try {
            const response = await fetch("/api/method/consensus.api.voting.download_receipt", {
                method: "POST",
                headers: { "Content-Type": "application/json", "X-Frappe-CSRF-Token": frappe.csrf_token },
                body: JSON.stringify({ poll_name: pollName, idempotency_key: key, eligibility_name: eligName }),
            });
            if (!response.ok) throw new Error("Receipt is not available or session expired.");
            const blob = await response.blob();
            if (blob.type !== "application/pdf") throw new Error("Server did not return a valid signed PDF receipt.");
            const url = URL.createObjectURL(blob);
            const a = document.createElement("a");
            a.href = url;
            a.download = `Consensus-Receipt-${pollName}.pdf`;
            a.click();
            URL.revokeObjectURL(url);
        } catch (e) {
            message(e.message + " Notice: Receipts cannot be retrieved if browser session was cleared.");
        }
    }

    function loadResults(pollName) {
        const body = $("poll-results-body");
        if (!body) return;

        frappe.call({
            method: "consensus.api.voting.public_poll_results",
            type: "GET",
            args: { poll_name: pollName },
            quiet: true,
            error: () => {
                body.innerHTML = `<div class="text-muted small">Official results are being certified and will be visible shortly.</div>`;
            },
            callback: function (r) {
                if (r && r.message && r.message.visible && r.message.results && r.message.results.length > 0) {
                    const results = r.message.results;
                    const totalWeight = results.reduce((acc, row) => acc + (parseFloat(row.total_weight) || 0), 0);
                    const totalVotes = results.reduce((acc, row) => acc + (parseInt(row.ballot_count) || 0), 0);

                    let html = `
                        <div class="table-responsive">
                            <table class="table table-sm table-bordered bg-white mb-2">
                                <thead class="thead-light">
                                    <tr>
                                        <th>Option</th>
                                        <th class="text-center">Ballots Cast</th>
                                        <th class="text-center">Total Weight</th>
                                        <th style="width: 35%;">Vote Share (%)</th>
                                    </tr>
                                </thead>
                                <tbody>
                    `;

                    results.forEach((row) => {
                        const weight = parseFloat(row.total_weight) || 0;
                        const pct = totalWeight > 0 ? ((weight / totalWeight) * 100).toFixed(1) : 0;
                        html += `
                            <tr>
                                <td><strong>${row.option_label}</strong></td>
                                <td class="text-center">${row.ballot_count}</td>
                                <td class="text-center font-weight-bold">${weight.toFixed(3)}</td>
                                <td>
                                    <div class="d-flex align-items-center">
                                        <div class="progress flex-grow-1 mr-2" style="height: 14px;">
                                            <div class="progress-bar bg-primary" role="progressbar" style="width: ${pct}%;"></div>
                                        </div>
                                        <small class="font-weight-bold">${pct}%</small>
                                    </div>
                                </td>
                            </tr>
                        `;
                    });

                    html += `
                                </tbody>
                            </table>
                        </div>
                        <div class="small text-muted d-flex justify-content-between">
                            <span>Total Ballots Cast: <strong>${totalVotes}</strong></span>
                            <span>Total Weighted Share: <strong>${totalWeight.toFixed(3)}</strong></span>
                        </div>
                    `;

                    body.innerHTML = html;
                } else {
                    body.innerHTML = `<div class="text-muted small">Official results are being certified and will be visible shortly.</div>`;
                }
            },
        });
    }

    function loadRegister(pollName) {
        const body = $("published-register-body");
        if (!body) return;

        frappe.call({
            method: "consensus.api.voting.public_ballot_register",
            type: "GET",
            args: { poll_name: pollName },
            quiet: true,
            error: () => {
                body.innerHTML = `<div class="text-muted small">Published register is not currently available.</div>`;
            },
            callback: function (r) {
                if (r && r.message && r.message.ballots) {
                    const data = r.message;
                    const ballots = data.ballots || [];

                    let html = `
                        <div class="mb-3">
                            <div class="bg-light p-2 rounded border small mb-3">
                                <div class="d-flex justify-content-between align-items-center mb-1">
                                    <strong>Register Integrity SHA-256 Hash:</strong>
                                    <button type="button" class="btn btn-link btn-xs p-0 text-primary font-weight-bold" id="btn-toggle-verify-register">
                                        🔍 Verify Hash (Instant In-Browser & CyberChef)
                                    </button>
                                </div>
                                <code class="voting-receipt-code text-dark font-weight-bold">${data.register_hash}</code>
                                <div id="register-verify-box" class="mt-2 p-2 bg-white border rounded" hidden>
                                    <p class="small text-muted mb-2">
                                        <strong>Verify Register Integrity (Ad-Free & Native In-Browser Check):</strong><br>
                                        1. Click <strong>Copy Register Text</strong> below.<br>
                                        2. Open <a href="https://gchq.github.io/CyberChef/#recipe=SHA2(256,64)" target="_blank" rel="noopener" class="font-weight-bold">CyberChef (by GCHQ) ↗</a> (a reputed, 100% ad-free, open-source tool).<br>
                                        3. Paste into the input area. The computed SHA-256 will match the Register Hash exactly.
                                    </p>
                                    <div id="register-local-verify-result" class="alert alert-success py-1 px-2 small mb-2" hidden></div>
                                    <textarea id="register-canonical-textarea" class="form-control form-control-sm mb-2" rows="3" readonly style="font-family: monospace; font-size: 11px;"></textarea>
                                    <div class="d-flex align-items-center" style="gap: 10px;">
                                        <button type="button" id="btn-copy-register-text" class="btn btn-sm btn-primary">📋 Copy Register Text</button>
                                        <a href="https://gchq.github.io/CyberChef/#recipe=SHA2(256,64)" target="_blank" rel="noopener" class="btn btn-sm btn-outline-secondary">
                                            🌐 Open CyberChef (Ad-Free) ↗
                                        </a>
                                        <span id="copy-register-status" class="small text-success"></span>
                                    </div>
                                </div>
                            </div>
                            <div class="d-flex flex-wrap mb-3" style="gap: 10px;">
                                <a href="/api/method/consensus.api.voting.download_public_register_pdf?poll_name=${encodeURIComponent(pollName)}" class="btn btn-outline-danger btn-sm font-weight-bold" target="_blank">
                                    📥 Download Register PDF (Digitally Signed)
                                </a>
                                <a href="/api/method/consensus.api.voting.download_public_register_csv?poll_name=${encodeURIComponent(pollName)}" class="btn btn-outline-success btn-sm font-weight-bold" target="_blank">
                                    📥 Download Register CSV
                                </a>
                            </div>
                        </div>

                        <!-- Interactive Ballot Hash Verification Box -->
                        <div id="ballot-verify-modal-box" class="alert alert-info border mb-3 p-3" hidden>
                            <div class="d-flex justify-content-between align-items-center mb-1">
                                <h6 class="font-weight-bold mb-0 text-primary">🔍 Verify Ballot Hash (Instant In-Browser & CyberChef)</h6>
                                <button type="button" class="close" id="btn-close-ballot-verify" style="font-size: 20px;">&times;</button>
                            </div>
                            <div class="small text-muted mb-2">
                                Receipt Code: <code id="verify-modal-receipt-code" class="text-primary font-weight-bold"></code> • Expected Ballot Hash: <code id="verify-modal-expected-hash" class="small text-dark font-weight-bold"></code>
                            </div>
                            <p class="small text-dark mb-2">
                                <strong>Instructions:</strong> Click <strong>Copy Text</strong> below, then open <a href="https://gchq.github.io/CyberChef/#recipe=SHA2(256,64)" target="_blank" rel="noopener" class="font-weight-bold">CyberChef (GCHQ) ↗</a> (a reputed, 100% ad-free tool) and paste into the input area. The resulting hash will match the Ballot Hash character-for-character.
                            </p>
                            <div id="ballot-local-verify-result" class="alert alert-success py-1 px-2 small mb-2" hidden></div>
                            <textarea id="ballot-canonical-textarea" class="form-control form-control-sm mb-2" rows="2" readonly style="font-family: monospace; font-size: 11px;"></textarea>
                            <div class="d-flex align-items-center" style="gap: 10px;">
                                <button type="button" id="btn-copy-ballot-text" class="btn btn-sm btn-primary">📋 Copy Text</button>
                                <a href="https://gchq.github.io/CyberChef/#recipe=SHA2(256,64)" target="_blank" rel="noopener" class="btn btn-sm btn-outline-secondary">
                                    🌐 Open CyberChef (Ad-Free) ↗
                                </a>
                                <span id="copy-ballot-status" class="small text-success"></span>
                            </div>
                        </div>

                        <div class="d-flex justify-content-between align-items-center mb-2">
                            <h6 class="font-weight-bold mb-0">Anonymous Ballot Entries (${ballots.length})</h6>
                            <input type="text" id="filter-ballots-input" class="form-control form-control-sm" placeholder="Search Receipt Code..." style="max-width: 220px;">
                        </div>

                        <div class="table-responsive" style="max-height: 380px; overflow-y: auto;">
                            <table class="table table-sm table-bordered bg-white mb-0" id="ballots-table">
                                <thead class="thead-light" style="position: sticky; top: 0;">
                                    <tr>
                                        <th>Receipt Code</th>
                                        <th>Selected Option</th>
                                        <th class="text-center">Weight</th>
                                        <th>Ballot Hash (SHA-256)</th>
                                        <th class="text-center" style="width: 85px;">Verify</th>
                                    </tr>
                                </thead>
                                <tbody id="ballots-table-body">
                    `;

                    ballots.forEach((b) => {
                        html += `
                            <tr>
                                <td><code class="voting-receipt-code text-primary font-weight-bold">${b.receipt_code}</code></td>
                                <td>${b.selected_option_label}</td>
                                <td class="text-center font-weight-bold">${parseFloat(b.voting_weight || 0).toFixed(3)}</td>
                                <td><code class="voting-receipt-code small text-muted">${b.ballot_hash}</code></td>
                                <td class="text-center">
                                    <button type="button" class="btn btn-outline-info btn-xs py-0 px-2 btn-verify-ballot" data-code="${b.receipt_code}">
                                        🔍 Verify
                                    </button>
                                </td>
                            </tr>
                        `;
                    });

                    html += `
                                </tbody>
                            </table>
                        </div>
                    `;

                    body.innerHTML = html;

                    // Toggle register verification box
                    $("btn-toggle-verify-register")?.addEventListener("click", async () => {
                        const box = $("register-verify-box");
                        if (!box) return;
                        box.hidden = !box.hidden;
                        if (!box.hidden && !$("register-canonical-textarea").value) {
                            $("register-canonical-textarea").value = "Loading canonical register payload…";
                            try {
                                const res = await call("get_register_canonical_text", { poll_name: pollName });
                                if (res && res.canonical_text) {
                                    $("register-canonical-textarea").value = res.canonical_text;
                                    const localHash = await computeSha256(res.canonical_text);
                                    const resultNode = $("register-local-verify-result");
                                    if (resultNode && localHash) {
                                        resultNode.hidden = false;
                                        if (localHash.toLowerCase() === (data.register_hash || "").toLowerCase()) {
                                            resultNode.className = "alert alert-success py-1 px-2 small mb-2";
                                            resultNode.innerHTML = `✅ <strong>Native Browser SHA-256:</strong> Computed hash (<code>${localHash}</code>) matches the certified register hash character-for-character!`;
                                        } else {
                                            resultNode.className = "alert alert-danger py-1 px-2 small mb-2";
                                            resultNode.innerHTML = `❌ <strong>Hash Mismatch:</strong> Computed <code>${localHash}</code> vs certified <code>${data.register_hash}</code>`;
                                        }
                                    }
                                }
                            } catch (e) {
                                $("register-canonical-textarea").value = e.message;
                            }
                        }
                    });

                    // Copy register text button
                    $("btn-copy-register-text")?.addEventListener("click", () => {
                        const text = $("register-canonical-textarea")?.value || "";
                        navigator.clipboard.writeText(text).then(() => {
                            $("copy-register-status").textContent = "✅ Copied to clipboard!";
                            setTimeout(() => { $("copy-register-status").textContent = ""; }, 3000);
                        });
                    });

                    // Individual ballot verification buttons
                    document.querySelectorAll(".btn-verify-ballot").forEach((btn) => {
                        btn.addEventListener("click", async () => {
                            const code = btn.dataset.code;
                            const modal = $("ballot-verify-modal-box");
                            if (!modal) return;
                            modal.hidden = false;
                            $("verify-modal-receipt-code").textContent = code;
                            $("verify-modal-expected-hash").textContent = "Loading…";
                            $("ballot-canonical-textarea").value = "Fetching canonical ballot string…";
                            $("copy-ballot-status").textContent = "";
                            const resultNode = $("ballot-local-verify-result");
                            if (resultNode) resultNode.hidden = true;
                            modal.scrollIntoView({ behavior: "smooth" });

                            try {
                                const res = await call("get_ballot_canonical_text", { poll_name: pollName, receipt_code: code });
                                if (res && res.canonical_text) {
                                    $("verify-modal-expected-hash").textContent = res.ballot_hash;
                                    $("ballot-canonical-textarea").value = res.canonical_text;
                                    const localHash = await computeSha256(res.canonical_text);
                                    if (resultNode && localHash) {
                                        resultNode.hidden = false;
                                        if (localHash.toLowerCase() === (res.ballot_hash || "").toLowerCase()) {
                                            resultNode.className = "alert alert-success py-1 px-2 small mb-2";
                                            resultNode.innerHTML = `✅ <strong>Native Browser SHA-256:</strong> Computed hash (<code>${localHash}</code>) matches the ballot hash character-for-character!`;
                                        } else {
                                            resultNode.className = "alert alert-danger py-1 px-2 small mb-2";
                                            resultNode.innerHTML = `❌ <strong>Hash Mismatch:</strong> Computed <code>${localHash}</code> vs expected <code>${res.ballot_hash}</code>`;
                                        }
                                    }
                                }
                            } catch (e) {
                                $("ballot-canonical-textarea").value = e.message;
                            }
                        });
                    });

                    $("btn-close-ballot-verify")?.addEventListener("click", () => {
                        $("ballot-verify-modal-box").hidden = true;
                    });

                    $("btn-copy-ballot-text")?.addEventListener("click", () => {
                        const text = $("ballot-canonical-textarea")?.value || "";
                        navigator.clipboard.writeText(text).then(() => {
                            $("copy-ballot-status").textContent = "✅ Copied!";
                            setTimeout(() => { $("copy-ballot-status").textContent = ""; }, 3000);
                        });
                    });

                    // Attach search filter
                    const searchInput = $("filter-ballots-input");
                    const tableBody = $("ballots-table-body");
                    if (searchInput && tableBody) {
                        searchInput.addEventListener("input", (e) => {
                            const term = e.target.value.toLowerCase().trim();
                            const rows = tableBody.querySelectorAll("tr");
                            rows.forEach((row) => {
                                const text = row.textContent.toLowerCase();
                                row.style.display = text.includes(term) ? "" : "none";
                            });
                        });
                    }
                } else {
                    body.innerHTML = `<div class="text-muted small">No anonymous ballots are published for this register.</div>`;
                }
            },
        });
    }

    // Initialize on page load
    async function init() {
        if (!frappe.session || frappe.session.user === "Guest") {
            $("consensus-loading").hidden = true;
            $("consensus-auth-message").hidden = false;
            return;
        }

        initTabs();

        try {
            const polls = await call("list_my_polls");
            state.polls = polls || [];
            $("consensus-loading").hidden = true;
            $("polls-tabs-container").hidden = false;

            renderPollsList();

            // Check if URL has a ?poll= parameter to open directly
            const urlParams = new URLSearchParams(window.location.search);
            const targetPoll = urlParams.get("poll");
            if (targetPoll) {
                const found = state.polls.find((p) => p.poll === targetPoll);
                if (found) {
                    openPoll(found.poll, found.eligibility_name);
                } else {
                    openPoll(targetPoll, null);
                }
            }
        } catch (err) {
            $("consensus-loading").hidden = true;
            $("consensus-auth-message").textContent = err.message || "Failed to load voting allocations.";
            $("consensus-auth-message").hidden = false;
        }
    }

    init();
})();
