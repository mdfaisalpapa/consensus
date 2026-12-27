import os
import frappe


def _asset_version():
    base = os.path.join(frappe.get_app_path("consensus"), "public")
    paths = [
        os.path.join(base, "css", "consensus.css"),
        os.path.join(base, "js", "consensus_voter.js"),
    ]
    mtimes = [int(os.path.getmtime(p)) for p in paths if os.path.exists(p)]
    return str(max(mtimes)) if mtimes else "1"


def get_context(context):
    context.is_standalone = bool(frappe.form_dict.get("standalone"))
    context.asset_version = _asset_version()
    if context.is_standalone:
        context.no_header = True
        context.no_sidebar = True
