import frappe
from frappe.model.document import Document
from frappe.utils import now_datetime


class ConsensusSignedConfirmation(Document):
	def validate(self):
		if self.status == "Verified" and not self.verified_by:
			self.verified_by = frappe.session.user
			self.verified_on = now_datetime()
		if not self.submitted_by:
			self.submitted_by = frappe.session.user
		if not self.submitted_on:
			self.submitted_on = now_datetime()
