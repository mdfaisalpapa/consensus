frappe.ui.form.on("Consensus Poll", {
    onload(frm) {
        setup_scope_picker(frm);
    },

    refresh(frm) {
        if (frm.is_new()) return;
        const roles = frappe.user_roles || [];
        const is_admin = roles.includes("System Manager") || roles.includes("Consensus Administrator");
        const is_elig_officer = is_admin || roles.includes("Consensus Eligibility Officer");
        if (!is_elig_officer) return;

        setup_scope_picker(frm);
        render_participation_stats(frm);
        render_poll_results_dashboard(frm);
        setup_electorate_and_register_buttons(frm);

        frm.add_custom_button(__("Manage Options"), () => {
            frappe.route_options = { poll: frm.doc.name };
            frappe.set_route("List", "Consensus Poll Option", "List");
        });

        if (is_admin && frm.doc.enable_signed_confirmation) {
            frm.add_custom_button(__("View Signed Confirmations"), () => {
                frappe.route_options = { poll: frm.doc.name };
                frappe.set_route("List", "Consensus Signed Confirmation", "List");
            }, __("Signed Confirmations"));

            frm.add_custom_button(__("Download All Signatures (ZIP)"), () => {
                window.open(`/api/method/consensus.api.voting.download_all_signatures_zip?poll_name=${encodeURIComponent(frm.doc.name)}`, "_blank");
            }, __("Signed Confirmations"));
        }

        if (frm.doc.status === "Draft" && ["Not Started", "Failed"].includes(frm.doc.snapshot_state)) {
            frm.add_custom_button(__("Build Eligibility Snapshot"), async () => {
                const response = await frappe.call({
                    method: "consensus.api.voting.build_snapshot",
                    args: { poll_name: frm.doc.name }, freeze: true,
                    freeze_message: __("Building frozen eligibility snapshot…"),
                });
                if (!response.exc) {
                    frappe.show_alert({ message: __("Snapshot completed"), indicator: "green" });
                    await frm.reload_doc();
                }
            }, __("Voting"));
        }

        if (frm.doc.status === "Draft" && frm.doc.snapshot_state === "Complete") {
            frm.add_custom_button(__("Open Poll"), async () => {
                await frappe.call({ method: "consensus.api.voting.open", args: { poll_name: frm.doc.name } });
                await frm.reload_doc();
            }, __("Voting"));
        }

        if (["Open", "Scheduled"].includes(frm.doc.status)) {
            frm.add_custom_button(__("Close Poll"), async () => {
                if (!window.confirm(__("Close this poll now?"))) return;
                await frappe.call({ method: "consensus.api.voting.close", args: { poll_name: frm.doc.name } });
                await frm.reload_doc();
            }, __("Voting"));
        }

        if (frm.doc.status === "Closed" && frm.doc.publish_anonymous_register && !frm.doc.register_published) {
            frm.add_custom_button(__("Publish Anonymous Register"), async () => {
                await frappe.call({
                    method: "consensus.api.voting.publish_ballot_register",
                    args: { poll_name: frm.doc.name },
                });
                await frm.reload_doc();
            }, __("Voting"));
        }

        if (frm.doc.status === "Closed" && frm.doc.result_visibility === "Manual" && !frm.doc.results_published) {
            frm.add_custom_button(__("Publish Results"), async () => {
                await frappe.call({
                    method: "consensus.api.voting.publish_poll_results",
                    args: { poll_name: frm.doc.name },
                });
                await frm.reload_doc();
            }, __("Voting"));
        }
    },
});

function setup_scope_picker(frm) {
    if (!frm.fields_dict.scope_selections) return;

    frappe.call({
        method: "frappe.client.get_list",
        args: {
            doctype: "Electorate Publication",
            filters: { status: "Approved" },
            fields: ["name", "title"],
            limit_page_length: 50,
        },
        callback: function (r) {
            const pubs = (r.message || []).map((p) => p.name);
            frm.fields_dict.scope_selections.grid.update_docfield_property("entity_ref", "options", pubs);
        },
    });

    if (frm.doc.status === "Draft" && frm.doc.snapshot_state !== "Complete") {
        frm.fields_dict.scope_selections.grid.add_custom_button?.(__("Select Scope Entity (Dropdown)"), () => {
            open_scope_picker_dialog(frm);
        });
    }
}

function open_scope_picker_dialog(frm) {
    const d = new frappe.ui.Dialog({
        title: __("Select Voting Scope Entity"),
        fields: [
            {
                fieldname: "scope_type",
                label: __("Provider Scope Type"),
                fieldtype: "Select",
                options: "publication\ngroup",
                default: "publication",
                change() {
                    const st = d.get_value("scope_type");
                    load_entities_for_dialog(d, st);
                },
            },
            {
                fieldname: "entity_select",
                label: __("Scope Entity"),
                fieldtype: "Select",
                reqd: 1,
                options: [],
            },
            {
                fieldname: "inclusion",
                label: __("Selection"),
                fieldtype: "Select",
                options: "Include\nExclude",
                default: "Include",
            },
        ],
        primary_action_label: __("Add to Scope"),
        primary_action(values) {
            const entity_id = values.entity_select.split(" | ")[0].trim();
            const child = frm.add_child("scope_selections");
            child.scope_type = values.scope_type;
            child.entity_ref = entity_id;
            child.inclusion = values.inclusion || "Include";
            frm.refresh_field("scope_selections");
            d.hide();
        },
    });

    load_entities_for_dialog(d, "publication");
    d.show();
}

function load_entities_for_dialog(dialog, scope_type) {
    if (scope_type === "publication") {
        frappe.call({
            method: "frappe.client.get_list",
            args: {
                doctype: "Electorate Publication",
                filters: { status: "Approved" },
                fields: ["name", "title"],
                limit_page_length: 50,
            },
            callback: function (r) {
                const pubs = r.message || [];
                const options = pubs.map((p) => `${p.name} | ${p.title}`);
                dialog.set_df_property("entity_select", "options", options);
                if (options.length) dialog.set_value("entity_select", options[0]);
            },
        });
    } else {
        frappe.call({
            method: "frappe.client.get_list",
            args: {
                doctype: "Block",
                fields: ["name", "block_name"],
                limit_page_length: 50,
            },
            callback: function (r) {
                const blocks = r.message || [];
                const options = blocks.map((b) => `${b.name} | ${b.block_name || b.name}`);
                dialog.set_df_property("entity_select", "options", options);
                if (options.length) dialog.set_value("entity_select", options[0]);
            },
        });
    }
}

frappe.ui.form.on("Consensus Poll Scope", {
    scope_type(frm, cdt, cdn) {
        const row = locals[cdt][cdn];
        if (row.scope_type === "publication") {
            frappe.call({
                method: "frappe.client.get_list",
                args: { doctype: "Electorate Publication", filters: { status: "Approved" }, fields: ["name"], limit_page_length: 50 },
                callback: function (r) {
                    frm.fields_dict.scope_selections.grid.update_docfield_property("entity_ref", "options", (r.message || []).map((p) => p.name));
                },
            });
        } else {
            frappe.call({
                method: "frappe.client.get_list",
                args: { doctype: "Block", fields: ["name"], limit_page_length: 50 },
                callback: function (r) {
                    frm.fields_dict.scope_selections.grid.update_docfield_property("entity_ref", "options", (r.message || []).map((b) => b.name));
                },
            });
        }
    },
});

function render_participation_stats(frm) {
    if (frm.doc.snapshot_state !== "Complete") return;

    const cast_count = parseInt(frm.doc.ballots_cast_count || (frm.doc.__onload && frm.doc.__onload.ballots_cast_count) || 0);
    const eligible_count = parseInt(frm.doc.eligible_voter_count || 0);
    const turnout_pct = eligible_count > 0 ? ((cast_count / eligible_count) * 100).toFixed(1) : "0.0";

    const badge_class = turnout_pct >= 50 ? "badge-success" : (turnout_pct > 0 ? "badge-primary" : "badge-secondary");
    const indicator_color = turnout_pct >= 50 ? "green" : (turnout_pct > 0 ? "blue" : "orange");

    const is_open_roll_call = frm.doc.status === "Open" && frm.doc.ballot_privacy === "Open Ballot (Roll-Call)";

    frm.dashboard.clear_headline();
    frm.dashboard.set_headline_alert(
        `<div class="d-flex align-items-center justify-content-between flex-wrap" style="gap: 15px;">
            <div>
                <strong>🗳️ Polling Participation:</strong>
                <span class="badge ${badge_class} ml-1" style="font-size: 13px; padding: 4px 8px;">
                    ${turnout_pct}% Turnout
                </span>
            </div>
            <div class="d-flex align-items-center flex-wrap" style="gap: 8px;">
                <span><strong>${cast_count}</strong> Votes Cast of <strong>${eligible_count}</strong> Eligible Voters</span>
                ${is_open_roll_call
                    ? `<a href="#" class="consensus-view-casted-voters small font-weight-bold">${__("View List")}</a>`
                    : ""}
                ${is_open_roll_call
                    ? `<span class="consensus-running-tally d-inline-flex align-items-center flex-wrap" style="gap: 6px;"></span>`
                    : ""}
            </div>
            <div class="text-muted small">
                Poll Status: <strong class="text-uppercase">${frm.doc.status}</strong>
            </div>
        </div>`,
        indicator_color
    );

    const $headline_host =
        frm.layout && frm.layout.message ? $(frm.layout.message) : $(frm.wrapper);
    $headline_host
        .off("click.consensus_casted_voters", ".consensus-view-casted-voters")
        .on("click.consensus_casted_voters", ".consensus-view-casted-voters", (e) => {
            e.preventDefault();
            open_casted_voters_dialog(frm);
        });

    if (is_open_roll_call) {
        frappe.call({
            method: "consensus.api.voting.get_running_option_tally",
            args: { poll_name: frm.doc.name },
            type: "GET",
            quiet: true,
            error: () => {},
            callback: (r) => {
                const opts = (r && r.message && r.message.options) || [];
                const $host = $headline_host.find(".consensus-running-tally");
                if (!$host.length || !opts.length) return;
                const chips = opts.map((o) => {
                    const label = frappe.utils.escape_html(o.option_label || o.option_key || "");
                    const count = parseInt(o.ballot_count || 0, 10);
                    return `<span class="badge badge-light border text-dark" style="font-size: 12px; padding: 3px 7px;">${label}: <strong>${count}</strong></span>`;
                });
                $host.html(`<span class="text-muted small">|</span> ${chips.join(" ")}`);
            },
        });
    }
}

function render_poll_results_dashboard(frm) {
    if (frm.doc.status !== "Closed" && !frm.doc.results_published) return;

    frappe.call({
        method: "consensus.api.voting.public_poll_results",
        args: { poll_name: frm.doc.name },
        type: "GET",
        quiet: true,
        error: () => {},
        callback: function (r) {
            if (!r || !r.message || !r.message.visible || !r.message.results || !r.message.results.length) return;

            const results = r.message.results;
            const total_weight = results.reduce((acc, row) => acc + (parseFloat(row.total_weight) || 0), 0);
            const total_votes = results.reduce((acc, row) => acc + (parseInt(row.ballot_count) || 0), 0);

            let resultsHtml = `
                <div class="border rounded p-3 mb-3 bg-light shadow-sm">
                    <div class="d-flex justify-content-between align-items-center mb-2">
                        <h5 class="mb-0 text-primary">📊 Official Poll Results & Outcome</h5>
                        <span class="badge badge-success px-2 py-1">Certified Tally</span>
                    </div>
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
                const pct = total_weight > 0 ? ((weight / total_weight) * 100).toFixed(1) : 0;
                resultsHtml += `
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

            resultsHtml += `
                            </tbody>
                        </table>
                    </div>
                    <div class="small text-muted d-flex justify-content-between">
                        <span>Total Ballots: <strong>${total_votes}</strong></span>
                        <span>Total Weighted Share: <strong>${total_weight.toFixed(3)}</strong></span>
                    </div>
                </div>
            `;

            // Display in dashboard section
            frm.dashboard.set_headline_alert(
                frm.dashboard.headline_alert ? frm.dashboard.headline_alert + resultsHtml : resultsHtml,
                "blue"
            );
        },
    });
}

function setup_electorate_and_register_buttons(frm) {
    let pub_id = frm.doc.approved_publication_id;
    if (!pub_id && frm.doc.scope_selections) {
        const pub_row = frm.doc.scope_selections.find((s) => s.scope_type === "publication" && s.entity_ref);
        if (pub_row) pub_id = pub_row.entity_ref;
    }

    if (pub_id) {
        frm.add_custom_button(__("📋 Provisional Electorate Roll"), () => {
            frappe.route_options = { publication: pub_id };
            frappe.set_route("List", "Provisional Electorate Member", "List");
        }, __("Electorate & Audit"));

        frm.add_custom_button(__("⚖️ Electorate Objections"), () => {
            frappe.route_options = { publication: pub_id };
            frappe.set_route("List", "Electorate Objection", "List");
        }, __("Electorate & Audit"));

        frm.add_custom_button(__("📜 Final Certified Roll"), () => {
            frappe.set_route("Form", "Electorate Publication", pub_id);
        }, __("Electorate & Audit"));
    }

    const can_amend =
        frm.doc.ballot_privacy === "Open Ballot (Roll-Call)" &&
        cint(frm.doc.allow_eligibility_amendments) === 1 &&
        frm.doc.snapshot_state === "Complete" &&
        ["Draft", "Scheduled", "Open"].includes(frm.doc.status);

    if (can_amend) {
        frm.add_custom_button(__("➕ Amend: Add Voter"), () => {
            open_amend_add_voter_dialog(frm, pub_id);
        }, __("Electorate & Audit"));

        frm.add_custom_button(__("✏️ Amend: Update Voter"), () => {
            open_amend_update_voter_dialog(frm);
        }, __("Electorate & Audit"));
    }

    if (cint(frm.doc.snapshot_amendment_count) > 0 || can_amend) {
        const count = cint(frm.doc.snapshot_amendment_count);
        frm.add_custom_button(__("📝 Electorate Amendments ({0})", [count]), () => {
            frappe.route_options = { poll: frm.doc.name };
            frappe.set_route("List", "Consensus Eligibility Amendment", "List");
        }, __("Electorate & Audit"));
    }

    if (frm.doc.snapshot_state === "Complete" && ["Open", "Closed"].includes(frm.doc.status)) {
        const cast_count = parseInt(frm.doc.ballots_cast_count || (frm.doc.__onload && frm.doc.__onload.ballots_cast_count) || 0);
        frm.add_custom_button(__("✅ Casted Voters ({0})", [cast_count]), () => {
            open_casted_voters_dialog(frm);
        }, __("Electorate & Audit"));
    }

    if (frm.doc.status === "Closed" && frm.doc.register_published) {
        frm.add_custom_button(__("🗳️ Anonymous Published Register"), () => {
            window.open(`/consensus-register?poll=${encodeURIComponent(frm.doc.name)}`, "_blank");
        }, __("Electorate & Audit"));

        frm.add_custom_button(__("📥 Download Register CSV"), () => {
            window.open(`/api/method/consensus.api.voting.download_public_register_csv?poll_name=${encodeURIComponent(frm.doc.name)}`, "_blank");
        }, __("Electorate & Audit"));

        frm.add_custom_button(__("📥 Download Register PDF"), () => {
            window.open(`/api/method/consensus.api.voting.download_public_register_pdf?poll_name=${encodeURIComponent(frm.doc.name)}`, "_blank");
        }, __("Electorate & Audit"));
    }
}

function open_amend_add_voter_dialog(frm, pub_id) {
    let manual_ref = false;
    const d = new frappe.ui.Dialog({
        title: __("Amend Electorate: Add Voter"),
        fields: [
            {
                fieldname: "context_ref",
                fieldtype: "Data",
                label: __("Context / Flat Reference"),
                description: __("e.g. TA1-1006"),
                onchange() {
                    const ctx = (d.get_value("context_ref") || "").trim();
                    if (!manual_ref && ctx) {
                        d.set_value("voter_ref", pub_id ? `${pub_id}:${ctx}` : ctx);
                    }
                },
            },
            {
                fieldname: "voter_ref",
                fieldtype: "Data",
                label: __("Provider Voter Reference"),
                reqd: 1,
                default: pub_id ? `${pub_id}:` : "",
                description: __("Must match provider format, e.g. <Publication>:<Flat No>"),
                onchange() {
                    const val = (d.get_value("voter_ref") || "").trim();
                    const ctx = (d.get_value("context_ref") || "").trim();
                    const expected = pub_id ? `${pub_id}:${ctx}` : ctx;
                    if (val && val !== expected && val !== `${pub_id}:`) {
                        manual_ref = true;
                    }
                },
            },
            {
                fieldname: "voter_user",
                fieldtype: "Link",
                options: "User",
                label: __("Voter User (Email)"),
                reqd: 1,
                description: __("Must be an existing Frappe User account"),
            },
            {
                fieldname: "voting_weight",
                fieldtype: "Float",
                label: __("Voting Weight"),
                reqd: 1,
                default: 1,
            },
            {
                fieldname: "voter_category",
                fieldtype: "Data",
                label: __("Voter Category"),
                default: "Residential Owner",
            },
            {
                fieldname: "reason",
                fieldtype: "Small Text",
                label: __("Audit Reason"),
                reqd: 1,
            },
        ],
        primary_action_label: __("Add Voter & Reseal Snapshot"),
        async primary_action(values) {
            const r = await frappe.call({
                method: "consensus.api.voting.amend_add_voter",
                args: {
                    poll_name: frm.doc.name,
                    voter_ref: values.voter_ref,
                    voter_user: values.voter_user,
                    voting_weight: values.voting_weight,
                    context_ref: values.context_ref || null,
                    voter_category: values.voter_category || null,
                    reason: values.reason,
                },
                freeze: true,
                freeze_message: __("Adding voter and resealing snapshot..."),
            });
            if (r.message) {
                frappe.show_alert({
                    message: __("Added voter ({0}). New eligible count: {1}", [
                        r.message.amendment,
                        r.message.eligible_voter_count,
                    ]),
                    indicator: "green",
                });
                d.hide();
                frm.reload_doc();
            }
        },
    });
    d.show();
}

function open_amend_update_voter_dialog(frm) {
    let voter_map = {};
    let search_timer = null;

    const d = new frappe.ui.Dialog({
        title: __("Amend Electorate: Update Voter"),
        fields: [
            {
                fieldname: "search_query",
                fieldtype: "Data",
                label: __("Filter Unvoted Voters (Flat No / Email)"),
                description: __("Type to search eligible voters who have not yet cast a ballot"),
            },
            {
                fieldname: "eligibility_name",
                fieldtype: "Select",
                label: __("Eligible Unvoted Voter"),
                reqd: 1,
                onchange() {
                    const selected = d.get_value("eligibility_name");
                    const row = voter_map[selected];
                    if (row) {
                        d.set_value("current_voter_user", row.voter_user || "");
                        d.set_value("new_voter_user", row.voter_user || "");
                        d.set_value("new_voting_weight", flt(row.voting_weight));
                    }
                },
            },
            {
                fieldname: "current_voter_user",
                fieldtype: "Data",
                label: __("Current Voter User (Email)"),
                read_only: 1,
            },
            {
                fieldname: "new_voter_user",
                fieldtype: "Link",
                options: "User",
                label: __("New Voter User (Email)"),
                description: __("Select updated Frappe User email"),
            },
            {
                fieldname: "new_voting_weight",
                fieldtype: "Float",
                label: __("New Voting Weight"),
            },
            {
                fieldname: "reason",
                fieldtype: "Small Text",
                label: __("Audit Reason"),
                reqd: 1,
            },
        ],
        primary_action_label: __("Update Voter & Reseal Snapshot"),
        async primary_action(values) {
            const r = await frappe.call({
                method: "consensus.api.voting.amend_update_voter",
                args: {
                    poll_name: frm.doc.name,
                    eligibility_name: values.eligibility_name,
                    new_voter_user: values.new_voter_user || null,
                    new_voting_weight: values.new_voting_weight,
                    reason: values.reason,
                },
                freeze: true,
                freeze_message: __("Updating voter and resealing snapshot..."),
            });
            if (r.message) {
                frappe.show_alert({
                    message: __("Updated voter ({0}) -> {1}", [
                        r.message.amendment,
                        r.message.voter_user,
                    ]),
                    indicator: "green",
                });
                d.hide();
                frm.reload_doc();
            }
        },
    });

    const load_voters = async (q) => {
        const r = await frappe.call({
            method: "consensus.api.voting.search_amendable_voters",
            args: { poll_name: frm.doc.name, query: q || "" },
        });
        const rows = r.message || [];
        voter_map = {};
        const options = rows.map((row) => {
            voter_map[row.name] = row;
            const ctx = row.context_ref ? `${row.context_ref} — ` : "";
            return {
                value: row.name,
                label: `${ctx}${row.voter_user} (Weight: ${flt(row.voting_weight)}) [${row.name}]`,
            };
        });
        const field = d.get_field("eligibility_name");
        field.df.options = options;
        field.refresh();
        if (options.length === 1) {
            d.set_value("eligibility_name", options[0].value);
        }
    };

    d.show();
    load_voters("");

    const search_input = d.fields_dict.search_query && d.fields_dict.search_query.$input;
    if (search_input) {
        search_input.on("input", () => {
            clearTimeout(search_timer);
            search_timer = setTimeout(() => {
                load_voters(d.get_value("search_query"));
            }, 250);
        });
    }
}

function open_casted_voters_dialog(frm) {
    if (frm.doc.status !== "Open" || frm.doc.ballot_privacy !== "Open Ballot (Roll-Call)") {
        frappe.msgprint(__("Cast vote list is available only while an Open Ballot (Roll-Call) poll is Open."));
        return;
    }
    let search_timer = null;
    const esc = (val) => frappe.utils.escape_html(String(val == null ? "" : val));

    const d = new frappe.ui.Dialog({
        title: __("Cast Votes (Open Ballot) — {0}", [frm.doc.name]),
        size: "large",
        fields: [
            {
                fieldname: "search_query",
                fieldtype: "Data",
                label: __("Search Casted Voters (Flat No / Email / Vote / Auth Method)"),
                description: __("Open Ballot (Roll-Call): displays each voter's current cast selection while the poll is Open."),
            },
            {
                fieldname: "voters_html",
                fieldtype: "HTML",
            },
        ],
        primary_action_label: __("📥 Download CSV"),
        primary_action() {
            window.open(
                `/api/method/consensus.api.voting.download_casted_voters_csv?poll_name=${encodeURIComponent(frm.doc.name)}`,
                "_blank"
            );
        },
        secondary_action_label: __("Refresh"),
        secondary_action() {
            load_casted(d.get_value("search_query"));
        },
    });

    const render_table = (payload) => {
        const rows = payload.voters || [];
        const total_cast = cint(payload.total_cast);
        const matched = cint(payload.matched_count);
        const eligible = cint(payload.eligible_voter_count);
        const pct = eligible > 0 ? ((total_cast / eligible) * 100).toFixed(1) : "0.0";

        let html = `
            <div class="d-flex justify-content-between align-items-center mb-2 small text-muted">
                <span>Showing <strong>${rows.length}</strong> of <strong>${matched}</strong> matching voters (Total Cast: <strong>${total_cast}</strong> / ${eligible} — <strong>${pct}%</strong>)</span>
                <span>Sorted by latest vote first</span>
            </div>
        `;

        if (!rows.length) {
            html += `<div class="text-center text-muted py-4 border rounded">${__("No casted votes found.")}</div>`;
        } else {
            html += `
                <div class="table-responsive border rounded" style="max-height: 420px; overflow-y: auto;">
                    <table class="table table-sm table-hover mb-0" style="font-size: 12.5px;">
                        <thead class="thead-light" style="position: sticky; top: 0; z-index: 1;">
                            <tr>
                                <th style="width: 45px;">#</th>
                                <th>Flat / Context</th>
                                <th>Voter Email</th>
                                <th>Vote Cast</th>
                                <th class="text-right">Weight</th>
                                <th>Cast Time</th>
                                <th>Method</th>
                                <th class="text-center">Changes</th>
                            </tr>
                        </thead>
                        <tbody>
            `;
            rows.forEach((r, idx) => {
                const cast_ts = r.participated_on ? frappe.datetime.str_to_user(r.participated_on) : "-";
                const changes = cint(r.change_count);
                const vote_label = r.selected_option_label
                    ? `<span class="badge badge-primary">${esc(r.selected_option_label)}</span>`
                    : `<span class="text-muted">-</span>`;
                html += `
                    <tr>
                        <td class="text-muted">${idx + 1}</td>
                        <td><strong>${esc(r.context_ref || "-")}</strong></td>
                        <td>${esc(r.voter_user)}</td>
                        <td>${vote_label}</td>
                        <td class="text-right">${flt(r.voting_weight).toFixed(3)}</td>
                        <td class="text-nowrap">${esc(cast_ts)}</td>
                        <td><span class="badge badge-light border">${esc(r.authorization_method || "-")}</span></td>
                        <td class="text-center">${changes > 0 ? changes : "-"}</td>
                    </tr>
                `;
            });
            html += `</tbody></table></div>`;
        }
        d.fields_dict.voters_html.$wrapper.html(html);
    };

    const load_casted = async (q) => {
        d.fields_dict.voters_html.$wrapper.html(`<div class="text-muted py-3 text-center">${__("Loading casted voters...")}</div>`);
        const r = await frappe.call({
            method: "consensus.api.voting.get_casted_voters",
            args: { poll_name: frm.doc.name, query: q || "" },
        });
        if (r.message) {
            render_table(r.message);
        }
    };

    d.show();
    load_casted("");

    const search_input = d.fields_dict.search_query && d.fields_dict.search_query.$input;
    if (search_input) {
        search_input.on("input", () => {
            clearTimeout(search_timer);
            search_timer = setTimeout(() => {
                load_casted(d.get_value("search_query"));
            }, 250);
        });
    }
}
