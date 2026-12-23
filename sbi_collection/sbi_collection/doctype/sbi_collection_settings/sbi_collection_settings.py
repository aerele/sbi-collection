# Copyright (c) 2025, aerele.in and contributors
# For license information, please see license.txt

import frappe
from cryptography.exceptions import UnsupportedAlgorithm
from frappe.model.document import Document

from sbi_collection.crypto import load_private_key, load_public_key


class SBICollectionSettings(Document):
	def validate(self):
		if self.client_private_key:
			self._load_client_private_key()

	# -------------------------------------------------------------- #
	# Key loading - the single bridge between this DocType and crypto.py
	# -------------------------------------------------------------- #
	def load_keys(self):
		"""Return loaded key objects for the crypto envelope.

		Returns a tuple ``(client_private_key, sbi_public_key)``. The keys are
		read from the attached PEM files and the private key is decrypted
		using its stored passphrase.
		"""
		client_private_key = self._load_client_private_key()

		with open(self._file_path(self.sbi_public_key), "rb") as file:
			sbi_public_key = load_public_key(file.read())

		return client_private_key, sbi_public_key

	def _load_client_private_key(self):
		password = self.get_password("client_private_key_password", raise_exception=False)
		if not password:
			frappe.throw(frappe._("Client Private Key Password is required for an encrypted private key."))

		file = frappe.get_doc("File", {"file_url": self.client_private_key})
		if not file.is_private:
			frappe.throw(frappe._("Client Private Key must be uploaded as a private file."))

		with open(file.get_full_path(), "rb") as key_file:
			pem_bytes = key_file.read()
		try:
			return load_private_key(pem_bytes, password=password.encode("utf-8"))
		except (TypeError, ValueError, UnsupportedAlgorithm):
			frappe.throw(frappe._("Client Private Key must be encrypted with the configured password."))

	@staticmethod
	def _file_path(file_url):
		"""Resolve an Attach field's file_url to an absolute filesystem path."""
		return frappe.get_doc("File", {"file_url": file_url}).get_full_path()


@frappe.whitelist()
def get_settings():
	"""Return the cached SBI Collection Settings singleton document."""
	return frappe.get_cached_doc("SBI Collection Settings")
