import frappe

def get_context(context):
    context.no_header = True
    context.no_sidebar = True
    context.no_breadcrumbs = True
    context.title = "Voting Kiosk"
