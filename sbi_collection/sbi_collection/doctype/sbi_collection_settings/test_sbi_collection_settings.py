# Copyright (c) 2025, aerele.in and contributors
# For license information, please see license.txt

import io
import unittest
from unittest.mock import Mock, patch

import frappe
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.serialization import (
	BestAvailableEncryption,
	Encoding,
	NoEncryption,
	PrivateFormat,
	PublicFormat,
)

from sbi_collection.sbi_collection.doctype.sbi_collection_settings.sbi_collection_settings import (
	SBICollectionSettings,
)


class TestSBICollectionSettings(unittest.TestCase):
	@classmethod
	def setUpClass(cls):
		private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
		cls.encrypted_pem = private_key.private_bytes(
			Encoding.PEM, PrivateFormat.PKCS8, BestAvailableEncryption(b"test-passphrase")
		)
		cls.plain_pem = private_key.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption())
		cls.public_pem = private_key.public_key().public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo)

	def setUp(self):
		translate = patch("frappe._", side_effect=lambda message: message)
		throw = patch("frappe.throw", side_effect=frappe.ValidationError)
		translate.start()
		throw.start()
		self.addCleanup(throw.stop)
		self.addCleanup(translate.stop)
		self.settings = object.__new__(SBICollectionSettings)
		self.settings.__dict__.update(
			client_private_key="/private/files/client.pem",
			client_private_key_password="test-passphrase",
			sbi_public_key="/private/files/sbi.pem",
		)

	def _files(self, private_pem, is_private=True):
		def get_file(doctype, filters):
			self.assertEqual(doctype, "File")
			url = filters["file_url"]
			return Mock(is_private=is_private, get_full_path=lambda: url)

		def open_file(path, mode):
			self.assertEqual(mode, "rb")
			return io.BytesIO(private_pem if path.endswith("client.pem") else self.public_pem)

		return patch("frappe.get_doc", side_effect=get_file), patch("builtins.open", side_effect=open_file)

	def test_encrypted_private_key_loads_with_new_password(self):
		file_doc, file_open = self._files(self.encrypted_pem)
		with file_doc, file_open:
			self.settings.validate()
			client_key, sbi_key = self.settings.load_keys()
		self.assertEqual(client_key.public_key().public_numbers(), sbi_key.public_numbers())

	def test_missing_password_is_rejected(self):
		self.settings.__dict__["client_private_key_password"] = ""
		with patch.object(self.settings, "get_password", return_value=None):
			with self.assertRaises(frappe.ValidationError):
				self.settings.validate()

	def test_settings_without_a_key_can_be_saved_during_setup(self):
		self.settings.__dict__["client_private_key"] = None
		self.settings.__dict__["client_private_key_password"] = ""
		self.settings.validate()

	def test_unencrypted_private_key_is_rejected(self):
		file_doc, file_open = self._files(self.plain_pem)
		with file_doc, file_open:
			with self.assertRaises(frappe.ValidationError):
				self.settings.validate()

	def test_wrong_password_is_rejected(self):
		self.settings.__dict__["client_private_key_password"] = "incorrect"
		file_doc, file_open = self._files(self.encrypted_pem)
		with file_doc, file_open:
			with self.assertRaises(frappe.ValidationError):
				self.settings.validate()

	def test_public_file_is_rejected(self):
		file_doc, file_open = self._files(self.encrypted_pem, is_private=False)
		with file_doc, file_open:
			with self.assertRaises(frappe.ValidationError):
				self.settings.validate()

	def test_runtime_rejects_unencrypted_private_key(self):
		file_doc, file_open = self._files(self.plain_pem)
		with file_doc, file_open:
			with self.assertRaises(frappe.ValidationError):
				self.settings.load_keys()
