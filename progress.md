# Progress (consensus)
_Updated: 2026-12-22T15:06:57Z · autosave:gemini.google.com/app/8fbf56a70f48bac9_

Auto-checkpoint (Arch 15/35)

Recent architect context:
count and total_weight per option.

consensus/public/js/consensus_poll.js: Updated render_participation_stats(frm) to render a .consensus-running-tally chip container beside the View List link only when status === "Open" && ballot_privacy === "Open Ballot (Roll-Call)", fetching consensus.api.voting.get_running_option_tally and escaping labels with frappe.utils.escape_html. Secret Ballot and non-Open polls do not request or display the running tally.

consensus/tests/test_core_primitives.py: Extended test_casted_voters_view_list_open_ballot_only_while_open to assert running option counts on open roll-call polls, frappe.PermissionError on open secret ballots, and frappe.ValidationError after closing.

Verification

bench --site kvc3.local run-tests --module consensus.tests.test_core_primitives --test test_casted_voters_view_list_open_ballot_only_while_open: OK (1 test passed in 0.685s).

bench build --app consensus: OK (assets linked and esbuild completed).

Follow-up

Would you like to commit and push these changes (or inspect git diff --stat first), or check whether any other view (such as /consensus-vote or the poll results dashboard) should also stay hidden for open secret ballots?

commit and push to github

Staging the m
