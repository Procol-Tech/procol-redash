# -*- coding: utf-8 -*-
from __future__ import absolute_import, division, unicode_literals

import json
import time
from collections import OrderedDict
from contextlib import contextmanager
from unittest import TestCase as _TestCase

from redash.utils import anonymized as W
from redash.utils.anonymized import State


class TestCase(_TestCase):
    """Python 2.7 unittest has no subTest / assertRegex / assertNotRegex."""

    @contextmanager
    def subTest(self, **params):
        try:
            yield
        except AssertionError as e:
            raise AssertionError("{} {}".format(params, e))

    def assertRegex(self, text, pattern, msg=None):
        self.assertRegexpMatches(text, pattern, msg)

    def assertNotRegex(self, text, pattern, msg=None):
        self.assertNotRegexpMatches(text, pattern, msg)


def plan(name, col_type, values=None, sql=""):
    return W.classify_column(name, col_type, values or [], W.extract_tables(sql))


class ClassifyColumnTest(TestCase):
    def test_ids_statuses_dates_and_amounts_are_kept(self):
        for n, t in [
            ("id", "integer"),
            ("company_id", "integer"),
            ("ref_id", "string"),
            ("status", "integer"),
            ("created_at", "datetime"),
            ("bid_amount", "float"),
            ("gst", "float"),
            ("po_number", "string"),
            ("uuid", "string"),
        ]:
            self.assertEqual(plan(n, t)["action"], "keep", n)

    def test_identity_columns_become_tokens(self):
        self.assertEqual(
            (plan("vendor_name", "string")["action"], plan("vendor_name", "string")["kind"]), ("token", "Company")
        )
        self.assertEqual(plan("first_name", "string")["kind"], "Person")
        self.assertEqual(plan("email", "string")["kind"], "Email")
        self.assertEqual(plan("phone", "string")["kind"], "Phone")
        self.assertEqual(plan("pan_no", "string")["kind"], "PAN")
        self.assertEqual(plan("address", "string")["kind"], "Address")
        self.assertEqual(plan("password_digest", "string")["action"], "redact")

    def test_flags_about_identity_fields_stay(self):
        self.assertEqual(plan("is_phone_verified", "boolean")["action"], "keep")
        self.assertEqual(plan("should_receive_email", "boolean")["action"], "keep")
        self.assertEqual(plan("phone_number_length", "integer")["action"], "keep")

    def test_name_depends_on_the_table_in_the_sql(self):
        self.assertEqual(plan("name", "string", [], "select id, name from products where id = 1")["action"], "scan")
        self.assertEqual(plan("name", "string", [], "select c.id, c.name from companies c")["action"], "token")
        self.assertEqual(plan("name", "string", [], "")["action"], "token")
        self.assertEqual(plan("product_name", "string")["action"], "scan")
        self.assertEqual(
            plan("name", "string", [], "select id, name, status from companies limit 5")["kind"], "Company"
        )
        self.assertEqual(plan("name", "string", [], "select name from sb_users")["kind"], "Person")
        self.assertEqual(
            plan("name", "string", [], "select c.name from companies c join products p on true")["kind"], "Name"
        )

    def test_free_text_is_scanned_and_unknown_name_like_columns_tokenized(self):
        self.assertEqual(plan("remarks", "string")["action"], "scan")
        self.assertEqual(plan("response_body", "string")["action"], "scan")
        self.assertEqual(
            plan("approver_label", "string", ["Test User", "Demo Person", "Sample Person"])["action"], "token"
        )

    def test_sensitive_columns_are_not_kept(self):
        cases = {
            "account": "token",
            "vendor_account": "token",
            "beneficiary_account": "token",
            "upi_id": "token",
            "gst_id": "token",
            "pan_id": "token",
            "passport_no": "token",
            "cell_no": "token",
            "cheque_no": "token",
            "uan_number": "token",
            "old_value": "scan",
            "new_value": "scan",
            "stage_remarks": "scan",
            "price_comment": "scan",
            "total_remarks": "scan",
            "object_changes": "scan",
            "po_details": "scan",
            "misc": "scan",
            "other_details": "scan",
            "invite_info": "scan",
            "name1": "token",
            "email1": "token",
            "gst_no": "token",
            "ip_info": "token",
            "website": "token",
            "app_secret": "redact",
            "access_token": "redact",
            "push_tokens": "redact",
            "verification_code": "redact",
            "device_id": "token",
        }
        for n, action in cases.items():
            self.assertEqual(plan(n, "string")["action"], action, n)

    def test_ids_flags_and_statuses_stay(self):
        for n, t in [
            ("address_id", "integer"),
            ("address_type", "string"),
            ("email_template_id", "integer"),
            ("email_status", "string"),
            ("bank_account_id", "integer"),
            ("whatsapp_message_id", "string"),
            ("otp_attempts", "integer"),
            ("signature_id", "integer"),
            ("token_type", "string"),
            ("phone_prefix", "string"),
            ("mobile_app_version", "string"),
            ("vendor_code", "string"),
        ]:
            self.assertEqual(plan(n, t, ["active", "withdrawn"])["action"], "keep", n)
        self.assertEqual(plan("status", "string", ["active", "withdrawn", "draft"])["action"], "keep")

    def test_a_neutral_column_with_long_numbers_is_scanned(self):
        self.assertEqual(plan("?column?", "string", ["9876543210", "9123456789"])["action"], "scan")
        self.assertEqual(plan("?column?", "string", ["12", "7.5"])["action"], "keep")
        self.assertEqual(plan("field_type", "string", ['{"default": {"value": "27ABCPE1234F1ZV"}}'])["action"], "scan")


class SqlTest(TestCase):
    def test_tables(self):
        sql = 'select * from public.companies c join "users" u on u.company_id = c.id -- from secrets'
        self.assertEqual(W.extract_tables(sql), {"companies", "users"})
        sql = "select p.name from products p, companies c /* x */ where 1=1"
        self.assertEqual(W.extract_tables(sql), {"companies", "products"})
        self.assertEqual(plan("name", "string", [], "select p.name from products p, companies c")["action"], "token")


class ScanTest(TestCase):
    def test_checksums(self):
        self.assertTrue(W.verhoeff_valid("236"))
        self.assertFalse(W.verhoeff_valid("237"))

    def test_identity_data_is_masked_and_ids_left_alone(self):
        s = W.scan_text(
            State(),
            "Call Demo at 9876543210 or +91 98765 43210, mail demo.person@example.in. "
            "GSTIN 27ABCPE1234F1ZV PAN ABCPE1234F IFSC HDFC0001234 a/c 12345678901234. "
            "Ticket 123456789012, PO 4500001234, RFX-10001, vendor 100001.",
        )
        for leak in [
            "9876543210",
            "98765 43210",
            "exampleports",
            "27ABCPE1234F1ZV",
            "ABCPE1234F",
            "HDFC0001234",
            "12345678901234",
        ]:
            self.assertNotIn(leak, s)
        for kept in ["123456789012", "4500001234", "RFX-10001", "100001"]:
            self.assertIn(kept, s)
        self.assertRegex(s, r"Phone_1.*Phone_1")

    def test_secrets_are_removed(self):
        s = W.scan_text(
            State(), "https://b.s3.amazonaws.com/x.pdf?X-Amz-Credential=AKIA123&X-Amz-Signature=abcdef&foo=1"
        )
        self.assertNotRegex(s, "AKIA123|abcdef")
        self.assertEqual(s, "File_1.pdf")  # a file link: the whole link goes, not only its signature
        s = W.scan_text(State(), "https://app.example.com/api/export?X-Amz-Signature=abcdef&foo=1")
        self.assertNotIn("abcdef", s)
        self.assertIn("foo=1", s)
        s = W.scan_text(
            State(),
            '{"password":"hunter2","token":"abc123xyz","name":"x"} Authorization: Bearer abcdefghijkl '
            "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U",
        )
        self.assertNotRegex(s, "hunter2|abc123xyz|abcdefghijkl|eyJhbGci")
        self.assertIn('"name":"x"', s)

    def test_aadhaar_needs_a_label_and_ips_are_tokenized(self):
        s = W.scan_text(State(), "aadhaar no 234123412346 ticket 123456789012 from 203.0.113.42")
        self.assertIn("Aadhaar_1", s)
        self.assertIn("123456789012", s)
        self.assertIn("IP_1", s)

    def test_kept_ids_get_a_light_scan_only(self):
        st = State()
        self.assertEqual(W.light_scan(st, "27ABCPE1234F1ZV"), "GSTIN_1")
        # a GSTIN with a typo (wrong check digit) is still the company's GSTIN
        self.assertEqual(W.light_scan(st, "27ABCPE1234F1ZX"), "GSTIN_2")
        self.assertEqual(W.light_scan(st, "4500001234"), "4500001234")
        self.assertEqual(W.light_scan(st, "9876543210"), "9876543210")

    def test_json_identity_keys_replaced_product_names_kept(self):
        doc = {
            "vendor": {
                "name": "Sample Traders Pvt Ltd",
                "email": "a@b.in",
                "pan_no": "ABCPE1234F",
                "gst_no": "27ABCPE1234F1ZV",
                "city": "Pune",
            },
            "items": [{"name": "MS Pipe 40NB", "quantity": 3, "uom": "MT"}],
            "bank": {"account_number": "12345678901234", "ifsc_code": "HDFC0001234"},
            "note": "call 9876543210",
            "id": 100002,
        }
        out = json.loads(W.deep_scan(State(), json.dumps(doc)))
        self.assertEqual(out["vendor"]["name"], "Name_1")
        self.assertEqual(out["vendor"]["email"], "Email_1")
        self.assertEqual(out["vendor"]["pan_no"], "PAN_1")
        self.assertEqual(out["vendor"]["gst_no"], "GSTIN_1")
        self.assertEqual(out["items"][0], {"name": "MS Pipe 40NB", "quantity": 3, "uom": "MT"})
        self.assertRegex(out["bank"]["account_number"], "^Account_")
        self.assertRegex(out["bank"]["ifsc_code"], "^IFSC_")
        self.assertEqual(out["note"], "call Phone_1")
        self.assertEqual(out["id"], 100002)

    def test_yaml_and_ruby_hash_identity_keys_replaced(self):
        st = State()
        yaml = W.deep_scan(
            st,
            "---\nid: 7\nfirst_name: Test\nphone: '9876543210'\nname: Demo Engineering\nemail: r@example.net\nstatus: 1\n",
        )
        self.assertNotRegex(yaml, r"Test|9876543210|Demo|r@k\.in")
        self.assertIn("id: 7", yaml)
        self.assertIn("status: 1", yaml)
        ruby = W.deep_scan(st, "{u'contact_person': u'Demo Person', u'mobile': u'9123456789', u'qty': 5}")
        self.assertNotRegex(ruby, "Demo|9123456789")
        self.assertIn("'qty': 5", ruby)


class AnonymizeTest(TestCase):
    def test_tokens_are_consistent(self):
        cols = [
            {"name": "id", "type": "integer"},
            {"name": "vendor_name", "type": "string"},
            {"name": "remarks", "type": "string"},
        ]
        rows = [
            [1, "Sample Traders Pvt Ltd", "ok"],
            [2, "Demo Alloys", "mail a@b.com"],
            [3, "sample traders  pvt ltd", None],
        ]
        out, state = W.anonymize(rows, W.plan_all(cols, rows, ""))
        self.assertEqual([r[1] for r in out], ["Company_1", "Company_2", "Company_1"])
        self.assertEqual(out[1][2], "mail Email_1")
        self.assertIsNone(out[2][2])
        self.assertEqual(state.originals["Company_1"], "Sample Traders Pvt Ltd")

    def test_a_replaced_name_is_replaced_everywhere_else(self):
        cols = [
            {"name": "buyer_hub_name", "type": "string"},
            {"name": "trade_title", "type": "string"},
            {"name": "status", "type": "string"},
        ]
        rows = [
            ["Demo City Plant", "Steel pipes for Demo city plant, urgent", "active"],
            ["Demo Ports Ltd", "Cranes (Demo Ports Ltd)", "draft"],
        ]
        out, _ = W.anonymize(rows, W.plan_all(cols, rows, ""))
        self.assertNotRegex(json.dumps(out).lower(), "city|demo ports")
        self.assertRegex(out[0][1], r"Steel pipes for (Name|Company)_1, urgent")
        self.assertEqual([r[2] for r in out], ["active", "draft"])

    def test_query_data_keeps_columns_numbers_and_missing_cells(self):
        data = {
            "columns": [
                {"name": "id", "type": "integer"},
                {"name": "email", "type": "string"},
                {"name": "ok", "type": "boolean"},
            ],
            "rows": [{"id": 7, "email": "x@y.in", "ok": True}, {"id": 8}],
        }
        out = W.anonymize_query_data(data, "select id, email from users")
        self.assertEqual(out["columns"], data["columns"])
        self.assertEqual(
            out["rows"], [{"id": 7, "email": "Email_1", "ok": True}, {"id": 8, "email": None, "ok": None}]
        )


def run(columns, row, sql=""):
    """One row through the whole download path: (output row, output as text)."""
    cols = [{"name": n, "type": t} for n, t in columns]
    out = W.anonymize_query_data({"columns": cols, "rows": [dict(zip([n for n, _ in columns], row))]}, sql)["rows"][0]
    return out, json.dumps(out, ensure_ascii=False)


class EveryDataTypeTest(TestCase):
    """Every kind of data the download replaces: as its own column, inside free text and inside JSON."""

    COLUMNS = [
        # (column, value, token prefix)
        ("vendor_name", "Sample Traders Pvt Ltd", "Company_"),
        ("company_name", "Demo Engineering", "Company_"),
        ("buyer_name", "Demo Ports Ltd", "Company_"),
        ("first_name", "Test", "Person_"),
        ("last_name", "User", "Person_"),
        ("full_name", "Test User", "Person_"),
        ("created_by", "Sample Person", "Person_"),
        ("approver_name", "Demo Person", "Person_"),
        ("email", "test.user@example.co.in", "Email_"),
        ("cc_emails", "a@b.in, c@d.in", "Email_"),
        ("phone", "+91 98765 43210", "Phone_"),
        ("mobile_number", "09876543210", "Phone_"),
        ("whatsapp_no", "9876543210", "Phone_"),
        ("alternate_phone", "+44 20 7946 0958", "Phone_"),
        ("gst_no", "27ABCPE1234F1ZV", "GSTIN_"),
        ("gstin", "29ABCDE1234F1Z5", "GSTIN_"),
        ("pan_no", "ABCPE1234F", "PAN_"),
        ("pan", "ABCPK1234D", "PAN_"),
        ("aadhaar_number", "234123412346", "Aadhaar_"),
        ("ifsc_code", "HDFC0001234", "IFSC_"),
        ("account_number", "12345678901234", "Account_"),
        ("bank_name", "Sample Bank Branch", "Account_"),
        ("address", "Plot 1, Sample Industrial Area, Sample City", "Address_"),
        ("pincode", "400001", "Address_"),
        ("latitude", "19.0760", "Address_"),
        ("ip_address", "203.0.113.42", "IP_"),
        ("upi_id", "test@okbank", "Value_"),
        ("passport_no", "K1234567", "Value_"),
        ("cheque_no", "000123", "Value_"),
        ("utr_number", "HDFCR52026120312345", "Value_"),
        ("website", "example.co.in", "Value_"),
        ("device_id", "a1b2c3d4e5f6", "Value_"),
    ]

    def test_identity_columns_are_replaced(self):
        for column, value, prefix in self.COLUMNS:
            with self.subTest(column=column):
                out, text = run([("id", "integer"), (column, "string")], [7, value])
                self.assertTrue(out[column].startswith(prefix), out)
                self.assertNotIn(value, text)
                self.assertEqual(out["id"], 7)

    def test_secret_columns_are_removed(self):
        for column in [
            "password",
            "encrypted_password",
            "auth_token",
            "access_token",
            "otp",
            "api_key",
            "app_secret",
            "session_id",
            "verification_code",
            "push_token",
            "cookie",
            "app_key",
            "secret_key",
            "private_key",
        ]:
            with self.subTest(column=column):
                out, _ = run([(column, "string")], ["s3cr3tValue99"])
                self.assertEqual(out[column], "[removed]")
        # a numeric session_id (bids.session_id) is a foreign key, not a secret
        out, _ = run([("session_id", "integer")], [4411])
        self.assertEqual(out["session_id"], 4411)

    def test_name_column_by_table(self):
        cases = [
            ("select id, name from companies", "Company_"),
            ("select name from users", "Person_"),
            ("select name from sb_users", "Person_"),
            ("select c.name from companies c join trades t on t.company_id = c.id", "Name_"),
            ("select 'x' as name", "Name_"),
        ]
        for sql, prefix in cases:
            with self.subTest(sql=sql):
                out, _ = run([("name", "string")], ["Sample Traders Pvt Ltd"], sql)
                self.assertTrue(out["name"].startswith(prefix), out)
        out, _ = run([("name", "string")], ["MS Pipe 40NB"], "select id, name from products")
        self.assertEqual(out["name"], "MS Pipe 40NB")

    TEXT = [
        # (value inside text, token prefix or [removed])
        ("test.user@example.co.in", "Email_"),
        ("9876543210", "Phone_"),
        ("+91 98765 43210", "Phone_"),
        ("+91-9876543210", "Phone_"),
        ("09876543210", "Phone_"),
        ("+44 20 7946 0958", "Phone_"),
        ("27ABCPE1234F1ZV", "GSTIN_"),
        ("ABCPE1234F", "PAN_"),
        ("HDFC0001234", "IFSC_"),
        ("2341 2341 2346", "Aadhaar_"),
        ("203.0.113.42", "IP_"),
    ]

    def test_values_inside_free_text_are_replaced(self):
        for value, prefix in self.TEXT:
            with self.subTest(value=value):
                out, text = run(
                    [("remarks", "string")], ["Ticket 123456789012 for RFX-10001: see " + value + " today"]
                )
                self.assertNotIn(value, text)
                self.assertIn(prefix, out["remarks"])
                self.assertIn("123456789012", out["remarks"])
                self.assertIn("RFX-10001", out["remarks"])

    def test_labelled_numbers_inside_free_text_are_replaced(self):
        cases = [
            ("a/c 12345678901234", "12345678901234", "Account_"),
            ("Account No: 12345678901234", "12345678901234", "Account_"),
            ("aadhaar no 234123412346", "234123412346", "Aadhaar_"),
            ("UID: 234123412346", "234123412346", "Aadhaar_"),
        ]
        for text_in, value, prefix in cases:
            with self.subTest(text=text_in):
                out, text = run([("remarks", "string")], [text_in])
                self.assertNotIn(value, text)
                self.assertIn(prefix, out["remarks"])

    def test_secrets_inside_free_text_are_removed(self):
        cases = [
            (
                "https://app.example.com/export?X-Amz-Signature=deadbeef01&X-Amz-Credential=AKIAXYZ&a=1",
                ["deadbeef01", "AKIAXYZ"],
            ),
            ("https://app.example.com/reset?token=tok987654321", ["tok987654321"]),
            ("Authorization: Bearer abcdefghijklmnop", ["abcdefghijklmnop"]),
            (
                "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U",
                ["eyJhbGci"],
            ),
            ('{"password": "hunter2", "otp": "482913"}', ["hunter2", "482913"]),
            ("api_key=k_live_123456789", ["k_live_123456789"]),
            ("password: hunter2", ["hunter2"]),
        ]
        for text_in, leaks in cases:
            with self.subTest(text=text_in):
                _, text = run([("response_body", "string")], [text_in])
                for leak in leaks:
                    self.assertNotIn(leak, text)
                self.assertIn("[removed]", text)

    def test_identity_keys_inside_json_are_replaced(self):
        doc = {
            "contact_person": "Demo Person",
            "email": "s@example.org",
            "mobile": "9123456789",
            "phone": 9123456789,
            "pan_no": "ABCPK1234D",
            "gstin": "29ABCDE1234F1Z5",
            "address": "Plot 2, Demo Nagar, Demo City",
            "pincode": "500001",
            "account_number": "12345678901234",
            "ifsc": "SBIN0001234",
            "upi_id": "s@oksbi",
            "website": "example.in",
            "first_name": "Demo",
            "name": "Demo Ports Ltd",
            "access_token": "tok_abc_12345",
            "qty": 5,
            "uom": "MT",
            "status": "active",
            "product_name": "MS Pipe 40NB",
        }
        out, text = run([("meta", "string")], [json.dumps(doc)])
        for key in [
            "contact_person",
            "email",
            "mobile",
            "phone",
            "pan_no",
            "gstin",
            "address",
            "pincode",
            "account_number",
            "ifsc",
            "upi_id",
            "website",
            "first_name",
            "name",
            "access_token",
        ]:
            with self.subTest(key=key):
                self.assertNotIn(str(doc[key]), text)
        got = json.loads(out["meta"])
        self.assertEqual(
            (got["qty"], got["uom"], got["status"], got["product_name"]), (5, "MT", "active", "MS Pipe 40NB")
        )

    def test_kept_columns_stay_as_they_are(self):
        columns = [
            ("id", "integer"),
            ("company_id", "integer"),
            ("uuid", "string"),
            ("status", "string"),
            ("po_number", "string"),
            ("vendor_code", "string"),
            ("bid_amount", "float"),
            ("gst", "float"),
            ("created_at", "datetime"),
            ("is_active", "boolean"),
            ("currency", "string"),
            ("quantity", "float"),
        ]
        row = [
            7,
            100002,
            "0b6c1e2a-4f1d-4c5e-9a8b-1c2d3e4f5a6b",
            "withdrawn",
            "4500001234",
            "100001",
            125000.5,
            18.0,
            "2026-11-02T10:00:00",
            True,
            "INR",
            3.0,
        ]
        out, _ = run(columns, row)
        self.assertEqual([out[name] for name, _type in columns], row)

    def test_a_kept_code_column_still_hides_a_typed_in_gstin_or_email(self):
        out, text = run(
            [("vendor_code", "string"), ("reference_id", "string")], ["27ABCPE1234F1ZV", "test.user@example.in"]
        )
        self.assertEqual((out["vendor_code"], out["reference_id"]), ("GSTIN_1", "Email_1"))

    def test_a_file_kept_as_base64_is_removed(self):
        import base64

        blob = base64.b64encode(b"PK\x03\x04" + b"Sample Traders Pvt Ltd, PAN ABCPE1234F, 9876543210 " * 20).decode()
        for column, plan_action in [("encoded_report_data", "scan"), ("file_code", "keep")]:
            with self.subTest(column=column):
                out, text = run([(column, "string")], [blob])
                self.assertEqual(W.classify_column(column, "string", [blob], set())["action"], plan_action)
                self.assertEqual(out[column], "[removed]")
        out, text = run([("payload", "string")], [json.dumps({"file": blob, "name": "report.xlsx", "rows": 12})])
        self.assertNotIn(blob[:200], text)
        self.assertEqual(json.loads(out["payload"])["rows"], 12)
        # a long id or a sentence is not a file
        out, _ = run([("remarks", "string")], ["see 0b6c1e2a4f1d4c5e9a8b1c2d3e4f5a6b and RFX-10001"])
        self.assertEqual(out["remarks"], "see 0b6c1e2a4f1d4c5e9a8b1c2d3e4f5a6b and RFX-10001")


class CertificatesAndFilesTest(TestCase):
    """Vendor certificates: registration and licence numbers, uploaded files and their names."""

    def test_certificate_columns_are_replaced(self):
        cases = [
            ("udyam_number", "UDYAM-MH-26-0012345"),
            ("msme_no", "UDYAM-KA-03-0098765"),
            ("fssai_license_no", "10019022009876"),
            ("fssai", "10019022009876"),
            ("iec_code", "ABCPE1234F"),
            ("cin", "U12345MH2000PTC123456"),
            ("tan", "MUMS12345A"),
            ("certificate_number", "LDC2024123"),
            ("licence_id", "10019022009876"),
            ("trade_license_no", "TL/2024/5567"),
            ("registration_number", "REG-88712"),
            ("tax_no", "27ABCPE1234F1ZX"),
            ("vat_number", "GB123456789"),
        ]
        for column, value in cases:
            with self.subTest(column=column):
                out, text = run([("id", "integer"), (column, "string")], [7, value])
                self.assertNotIn(value, text)
                self.assertRegex(out[column], "^(Certificate|Value|GSTIN)_")

    def test_certificate_ids_that_are_foreign_keys_stay(self):
        for column in ["certificate_id", "ldc_certificate_id", "tds_section_id"]:
            with self.subTest(column=column):
                out, _ = run([(column, "integer")], [42])
                self.assertEqual(out[column], 42)
        self.assertEqual(plan("certificate_id", "string")["action"], "keep")

    def test_certificate_numbers_inside_text_and_json_are_replaced(self):
        cases = [
            ("Udyam UDYAM-MH-26-0012345 attached", "UDYAM-MH-26-0012345"),
            ("CIN: U12345MH2000PTC123456", "U12345MH2000PTC123456"),
            ("TAN MUMS12345A for TDS", "MUMS12345A"),
            ("FSSAI Lic. No 10019022009876", "10019022009876"),
            ("Udyog Aadhaar MH26A0012345", "MH26A0012345"),
        ]
        for text_in, value in cases:
            with self.subTest(text=text_in):
                out, text = run([("remarks", "string")], [text_in])
                self.assertNotIn(value, text)
                self.assertIn("Certificate_", out["remarks"])
        doc = [
            {"id": "q1", "value": "UDYAM-MH-26-0012345"},
            {"licence_id": 10019022009876, "issue_date": 1700000000},
            {"id": "q2", "value": "20019022001111", "display_value": "20019022001111"},
            {"rows": [["MAHARASHTRA", "10019022005555", "Sample Traders"]], "count": 20261203101500},
        ]
        out, text = run([("response_data", "string")], [json.dumps(doc)])
        self.assertNotIn("UDYAM-MH-26-0012345", text)
        self.assertNotIn("10019022009876", text)
        self.assertNotIn("20019022001111", text)
        self.assertNotIn("10019022005555", text)
        self.assertIn("1700000000", text)
        self.assertIn("20261203101500", text)  # a number (not a string) under an ordinary key stays
        # a 14-digit number with no licence word next to it is left alone (ids, timestamps)
        out, _ = run([("remarks", "string")], ["batch 20261203101500 done"])
        self.assertEqual(out["remarks"], "batch 20261203101500 done")

    def test_uploaded_files_become_file_tokens_with_their_type(self):
        link = (
            "https://sample-bucket.s3.ap-south-1.amazonaws.com/uploads/77/GST%20Certificate%20-%20Sample%20Traders.pdf"
        )
        signed = link + "?X-Amz-Credential=AKIAXYZ&X-Amz-Signature=deadbeef01"
        doc = [[{"label": "GST Certificate - Sample Traders.pdf", "url": link, "public_url": signed}]]
        out, text = run([("response_data", "string")], [json.dumps(doc)])
        got = json.loads(out["response_data"])[0][0]
        self.assertEqual(got, {"label": "File_1.pdf", "url": "File_1.pdf", "public_url": "File_1.pdf"})
        for leak in ["Sample", "amazonaws", "AKIAXYZ", "deadbeef01"]:
            self.assertNotIn(leak, text)

    def test_file_links_and_names_in_their_own_columns(self):
        columns = [("file_url", "string"), ("file_name", "string"), ("remarks", "string"), ("content_type", "string")]
        row = [
            "https://sample-bucket.s3.ap-south-1.amazonaws.com/inbox/12/invoice_sample_traders.xlsx",
            "Tax Invoice - Sample Traders.xlsx",
            "see https://cdn.example.com/docs/msme_certificate.pdf?v=2 and https://app.example.com/rfq/123",
            "application/pdf",
        ]
        out, text = run(columns, row)
        self.assertEqual(out["file_url"], "File_1.xlsx")
        self.assertEqual(out["file_name"], "File_2.xlsx")
        self.assertEqual(out["remarks"], "see File_3.pdf and https://app.example.com/rfq/123")
        self.assertEqual(out["content_type"], "application/pdf")
        self.assertNotIn("sample_traders", text.lower())


class VehicleTest(TestCase):
    def test_vehicle_numbers_are_replaced(self):
        for value in ["MH12AB1234", "MH 12 A 1234", "KA-01-AB-1234", "GJ/05/CT1234", "22BH1234AA", "MH123456"]:
            with self.subTest(value=value):
                out, text = run([("id", "integer"), ("vehicle_number", "string")], [7, value])
                self.assertTrue(out["vehicle_number"].startswith("Vehicle_"), out)
                self.assertNotIn(value, text)
        out, text = run([("remarks", "string")], ["Truck MH 12 AB 1234 reached gate, same as MH12AB1234"])
        self.assertEqual(out["remarks"], "Truck Vehicle_1 reached gate, same as Vehicle_1")
        out, _ = run([("meta", "string")], [json.dumps({"truck_no": "DL1CAB1234", "qty": 3})])
        self.assertEqual(json.loads(out["meta"]), {"truck_no": "Vehicle_1", "qty": 3})

    def test_product_codes_are_not_vehicle_numbers(self):
        out, _ = run([("remarks", "string")], ["MS40NB1234 pipe, RFX-10001, PO 4500001234"])
        self.assertEqual(out["remarks"], "MS40NB1234 pipe, RFX-10001, PO 4500001234")


class DataListTest(TestCase):
    """One case per kind of data the download replaces: its usual columns and an example, end to end."""

    ROWS = [
        # (kind of data, column, value, expected prefix, sql)
        ("company", "companies.name", "Sample Traders Pvt Ltd", "Company_", "select name from companies"),
        ("company", "company_leads.name", "Sample Traders Pvt Ltd", "Company_", "select name from company_leads"),
        ("company", "vendor_name", "Sample Traders Pvt Ltd", "Company_", ""),
        ("company", "buyer_name", "Sample Traders Pvt Ltd", "Company_", ""),
        ("company", "bidder_name", "Sample Traders Pvt Ltd", "Company_", ""),
        ("company", "client_name", "Sample Traders Pvt Ltd", "Company_", ""),
        ("person", "first_name", "Test", "Person_", "select first_name from users"),
        ("person", "last_name", "User", "Person_", "select last_name from users"),
        ("person", "owner_name", "Test User", "Person_", ""),
        ("person", "created_by", "Test User", "Person_", ""),
        ("person", "approver_name", "Test User", "Person_", ""),
        ("person", "sb_users.name", "Test User", "Person_", "select name from sb_users"),
        ("other name", "name", "Sample Plant", "Name_", "select name from trades t join companies c on true"),
        ("email", "email", "test.user@example.com", "Email_", ""),
        ("email", "cc_emails", "test.user@example.com, a@example.com", "Email_", ""),
        ("phone", "phone", "+91 90000 00000", "Phone_", ""),
        ("phone", "mobile_number", "9000000000", "Phone_", ""),
        ("phone", "whatsapp_no", "09000000000", "Phone_", ""),
        ("phone", "contact_no", "+44 20 7946 0958", "Phone_", ""),
        ("address", "address", "12, Sample Street, Pune", "Address_", ""),
        ("address", "pincode", "411001", "Address_", ""),
        ("address", "latitude", "18.5204", "Address_", ""),
        ("pan", "pan_no", "ABCDE1234F", "PAN_", ""),
        ("gstin", "gst_no", "27ABCDE1234F1Z5", "GSTIN_", ""),
        ("gstin", "tax_no", "27ABCDE1234F1ZX", "GSTIN_", ""),
        ("pan", "tax_no", "ABCPE1234F", "PAN_", ""),
        ("bank", "bank_name", "Sample Bank Pune", "Account_", ""),
        ("bank", "account_number", "000012345678", "Account_", ""),
        ("bank", "ifsc_code", "SBIN0001234", "IFSC_", ""),
        ("aadhaar", "aadhaar_number", "999988887777", "Aadhaar_", ""),
        ("certificate", "certificate_number", "LDC2024123", "Certificate_", ""),
        ("certificate", "fssai_code", "10019022009876", "Certificate_", ""),
        ("certificate", "tan_number", "MUMS12345A", "Certificate_", ""),
        ("certificate", "udyam_number", "UDYAM-MH-00-0000000", "Certificate_", ""),
        ("certificate", "iec_code", "0123456789", "Certificate_", ""),
        (
            "file",
            "file_url",
            "https://sample-bucket.s3.ap-south-1.amazonaws.com/x/GST Certificate - Sample Traders.pdf",
            "File_",
            "",
        ),
        (
            "file",
            "filename",
            "GST Certificate - Sample Traders.pdf",
            "File_",
            "select filename from active_storage_blobs",
        ),
        ("value", "upi_id", "test@okbank", "Value_", ""),
        ("value", "passport_no", "K1234567", "Value_", ""),
        ("value", "cheque_no", "000123", "Value_", ""),
        ("value", "utr_number", "SBINR52026120312345", "Value_", ""),
        ("value", "website", "example.com", "Value_", ""),
        ("value", "device_id", "a1b2c3d4e5f6", "Value_", ""),
        ("value", "vat_number", "GB123456789", "Value_", ""),
        ("vehicle", "vehicle_number", "MH 12 AB 0000", "Vehicle_", ""),
        ("ip", "ip_address", "203.0.113.10", "IP_", ""),
        ("ip", "ip_info", "203.0.113.10", "IP_", ""),
    ]

    def test_every_row_as_a_column(self):
        for row, column, value, prefix, sql in self.ROWS:
            with self.subTest(row=row, column=column):
                name = column.split(".")[-1]
                out, text = run([("id", "integer"), (name, "string")], [7, value], sql)
                self.assertTrue(str(out[name]).startswith(prefix), out)
                self.assertNotIn(value, text)

    def test_removed_rows(self):
        for column in ["password_digest", "access_token", "otp", "app_secret", "app_key", "session_id"]:
            with self.subTest(column=column):
                out, _ = run([(column, "string")], ["s3cr3tValue99"])
                self.assertEqual(out[column], "[removed]")
        cases = [
            "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.abcdefghijkl",
            "https://app.example.com/x?X-Amz-Signature=deadbeef01",
            "https://app.example.com/x?token=tok987654321",
            "https://app.example.com/x?key=key987654321",
        ]
        for text_in in cases:
            with self.subTest(text=text_in):
                out, text = run([("request_log", "string")], [text_in])
                self.assertIn("[removed]", out["request_log"])
                for leak in ["eyJhbGci", "deadbeef01", "tok987654321", "key987654321"]:
                    self.assertNotIn(leak, text)
        import base64

        blob = base64.b64encode(b"PK\x03\x04" + b"x" * 300).decode()
        for column in ["encoded_report_data", "data"]:
            with self.subTest(column=column):
                out, _ = run([(column, "string")], [blob])
                self.assertEqual(out[column], "[removed]")

    def test_every_row_inside_json(self):
        doc = {
            "vendor": {
                "name": "Sample Traders Pvt Ltd",
                "email": "test.user@example.com",
                "phone": "9000000000",
                "pan_no": "ABCDE1234F",
                "gstin": "27ABCDE1234F1Z5",
                "address": "12, Sample Street",
                "account_number": "000012345678",
                "ifsc": "SBIN0001234",
                "upi_id": "test@okbank",
            },
            "certificates": [
                {"msme": "UDYAM-MH-00-0000000", "licence_id": 10019022009876},
                [
                    {
                        "label": "GST Certificate - Sample Traders.pdf",
                        "url": "https://sample-bucket.s3.ap-south-1.amazonaws.com/x/gst.pdf",
                    }
                ],
            ],
            "truck_no": "MH12AB0000",
            "ip": "203.0.113.10",
            "token": "abc123secret",
            "qty": 5,
            "status": "active",
        }
        out, text = run([("meta", "string")], [json.dumps(doc)])
        for leak in [
            "Sample Traders",
            "test.user@example.com",
            "9000000000",
            "ABCDE1234F",
            "27ABCDE1234F1Z5",
            "Sample Street",
            "000012345678",
            "SBIN0001234",
            "test@okbank",
            "UDYAM-MH-00-0000000",
            "10019022009876",
            "amazonaws",
            "MH12AB0000",
            "203.0.113.10",
            "abc123secret",
        ]:
            with self.subTest(leak=leak):
                self.assertNotIn(leak, text)
        got = json.loads(out["meta"])
        self.assertEqual((got["qty"], got["status"]), (5, "active"))


class SameValueSamePlaceholderTest(TestCase):
    def test_a_phone_a_vehicle_and_an_aadhaar_written_differently_get_one_placeholder(self):
        columns = [
            ("phone", "string"),
            ("vehicle_number", "string"),
            ("aadhaar_number", "string"),
            ("remarks", "string"),
        ]
        row = [
            "+91 90000 00000",
            "MH 12 AB 1234",
            "2341 2341 2346",
            "call 9000000000, truck MH12AB1234, aadhaar 234123412346",
        ]
        out, _ = run(columns, row)
        self.assertEqual(
            (out["phone"], out["vehicle_number"], out["aadhaar_number"]), ("Phone_1", "Vehicle_1", "Aadhaar_1")
        )
        self.assertEqual(out["remarks"], "call Phone_1, truck Vehicle_1, aadhaar Aadhaar_1")

    def test_a_file_link_with_spaces_in_its_path(self):
        link = "https://sample-bucket.s3.ap-south-1.amazonaws.com/uploads/77/GST Certificate - Sample Traders.pdf?X-Amz-Signature=ab"
        out, text = run([("file_url", "string"), ("remarks", "string")], [link, "see " + link + " today"])
        self.assertEqual(out["file_url"], "File_1.pdf")
        self.assertEqual(out["remarks"], "see File_1.pdf today")
        self.assertNotIn("Sample", text)


class OneCompanyOnePlaceholderTest(TestCase):
    def test_a_company_named_again_in_json_and_text_keeps_its_placeholder(self):
        columns = [("vendor_name", "string"), ("remarks", "string"), ("meta", "string")]
        row = [
            "Sample Traders Pvt Ltd",
            "Sample Traders Pvt Ltd quoted late",
            json.dumps({"vendor": {"name": "Sample Traders Pvt Ltd", "pan_no": "ABCPE1234F"}}),
        ]
        out, _ = run(columns, row)
        self.assertEqual(out["vendor_name"], "Company_1")
        self.assertEqual(out["remarks"], "Company_1 quoted late")
        self.assertEqual(json.loads(out["meta"])["vendor"]["name"], "Company_1")


class NotTooMuchTest(TestCase):
    """What must stay: text next to a link, ids, and codes that only look like a TAN or a number plate."""

    def test_text_after_a_folder_link_stays(self):
        out, _ = run(
            [("remarks", "string")], ["see https://b.s3.amazonaws.com/folder/ for vendor list, and policy.pdf later"]
        )
        self.assertEqual(out["remarks"], "see File_1 for vendor list, and policy.pdf later")

    def test_a_14_digit_id_under_an_id_key_stays(self):
        out, _ = run([("meta", "string")], [json.dumps({"order_no": "20261203000001", "value": "10019022009876"})])
        self.assertEqual(json.loads(out["meta"]), {"order_no": "20261203000001", "value": "Certificate_1"})

    def test_codes_that_look_like_a_tan_or_a_plate_stay(self):
        out, _ = run([("sap_code", "string"), ("material_code", "string")], ["ABCD12345E", "GA12AB1234"])
        self.assertEqual((out["sap_code"], out["material_code"]), ("ABCD12345E", "GA12AB1234"))


class ReviewCasesTest(TestCase):
    """Cases found in review: speed, crashes, leaks and values that must stay."""

    def test_a_cut_off_quoted_value_with_many_escapes_is_fast(self):
        start = time.time()
        out, _ = run([("remarks", "string")], ['message: "Dear Sir' + "\\n" * 5000 + "Please call 9876543210"])
        self.assertLess(time.time() - start, 2)
        self.assertIn("Phone_1", out["remarks"])

    def test_many_rows_with_a_different_company_each_are_fast(self):
        cols = [{"name": "vendor_name", "type": "string"}] + [
            {"name": "remarks%d" % j, "type": "string"} for j in range(8)
        ]
        rows = [
            dict(
                [("vendor_name", "Vendor %d Traders Pvt Ltd" % i)]
                + [("remarks%d" % j, "Quote from Vendor %d Traders Pvt Ltd" % i) for j in range(8)]
            )
            for i in range(5000)
        ]
        start = time.time()
        out = W.anonymize_query_data({"columns": cols, "rows": rows}, "")["rows"]
        self.assertLess(time.time() - start, 10)
        self.assertEqual(out[4999]["remarks7"], "Quote from " + out[4999]["vendor_name"])

    def test_kept_columns_are_not_touched_by_name_spreading(self):
        out = W.anonymize_query_data(
            {
                "columns": [{"name": "vendor_state", "type": "string"}, {"name": "status", "type": "string"}],
                "rows": [
                    {"vendor_state": "Active", "status": "Active"},
                    {"vendor_state": "Inactive", "status": "Draft"},
                ],
            },
            "",
        )["rows"]
        self.assertEqual([r["status"] for r in out], ["Active", "Draft"])

    def test_json_as_jsonb_and_as_text_give_the_same_result(self):
        # OrderedDict: on Python 2 a dict literal has no fixed key order, and the placeholder numbers follow it
        doc = OrderedDict([("contact", 9876543210), ("rfq_id", 7012345678), ("otp", 482913), ("note", "call 9123456789")])
        as_object, _ = run([("meta", "string")], [doc])
        as_text, _ = run([("meta", "string")], [json.dumps(doc)])
        self.assertEqual(json.loads(as_object["meta"]), json.loads(as_text["meta"]))
        got = json.loads(as_text["meta"])
        self.assertEqual(got, {"contact": "Phone_1", "rfq_id": 7012345678, "otp": "[removed]", "note": "call Phone_2"})

    def test_very_deep_json_does_not_crash_or_pass_through(self):
        out, _ = run([("meta", "string")], ["[" * 5000 + "]" * 5000])
        self.assertTrue(out["meta"].startswith("["))
        deep = {"email": "x@example.in"}
        for _ in range(60):
            deep = {"a": deep}
        out, text = run([("meta", "string")], [deep])
        self.assertNotIn("x@example.in", text)

    def test_leaks_found_in_review(self):
        cases = [
            ([("login_mobile", "string")], ["9876543210"]),
            ([("ref_no", "string")], ["call 9876543210"]),
            ([("ref_no", "string")], ["+91 98765 43210"]),
            ([("contact", "integer")], [9876543210]),
            ([("remarks", "string")], ["call 919876543210"]),
            ([("postal_code", "string")], ["411001"]),
            ([("pin", "string")], ["411001"]),
            ([("remarks", "string")], ["pan abcpe1234f gst 27abcde1234f1z5"]),
        ]
        for columns, row in cases:
            with self.subTest(columns=columns):
                _, text = run(columns, row)
                for leak in ["9876543210", "98765 43210", "411001", "abcpe1234f", "27abcde1234f1z5"]:
                    self.assertNotIn(leak, text)

    def test_values_that_must_stay(self):
        out, _ = run([("category", "string"), ("city", "string")], ["Raw Material", "Mumbai"])
        self.assertEqual((out["category"], out["city"]), ("Raw Material", "Mumbai"))
        out, _ = run(
            [("remarks", "string")], ["RFQ 7012345678, PO# 9000123456, invoice MH-01-INV-2023 and GJ 24 PO 1001"]
        )
        self.assertEqual(out["remarks"], "RFQ 7012345678, PO# 9000123456, invoice MH-01-INV-2023 and GJ 24 PO 1001")
        out, _ = run([("uid", "string")], ["a1b2c3"])
        self.assertEqual(out["uid"], "a1b2c3")
        out, _ = run([("meta", "string")], [json.dumps({"value": "20240301123045"})])
        self.assertEqual(json.loads(out["meta"]), {"value": "20240301123045"})


class SecondReviewTest(TestCase):
    """Cases from the second review: labelled phones, JSON keys, JSON in kept columns, numbers in JSON."""

    def test_phones_written_with_a_label_are_replaced_and_ids_stay(self):
        cases = [
            "Mobile No. 9876543210",
            "Contact no: 9876543210",
            "Phone number 9876543210",
            "WhatsApp No 9876543210",
            "vendor 9876543210",
        ]
        for text_in in cases:
            with self.subTest(text=text_in):
                out, text = run([("remarks", "string")], [text_in])
                self.assertNotIn("9876543210", text)
                out, text = run([("meta", "string")], [json.dumps({"note": text_in})])
                self.assertNotIn("9876543210", text)
        out, _ = run([("remarks", "string")], ["RFQ 7012345678, PO# 9000123456"])
        self.assertEqual(out["remarks"], "RFQ 7012345678, PO# 9000123456")

    def test_json_keys_are_scanned(self):
        doc = {"approvals": {"test.user@example.com": "approved"}}
        for value in (doc, json.dumps(doc)):
            with self.subTest(stored_as=type(value).__name__):
                out, text = run([("meta", "string")], [value])
                self.assertNotIn("test.user@example.com", text)
                self.assertEqual(json.loads(out["meta"]), {"approvals": {"Email_1": "approved"}})

    def test_json_in_a_kept_column_gets_the_light_scan(self):
        out, text = run([("email_settings", "string")], [{"cc": ["test.user@example.com"], "enabled": True}])
        self.assertEqual(json.loads(out["email_settings"]), {"cc": ["Email_1"], "enabled": True})

    def test_numbers_inside_json_with_a_token_rule_are_replaced(self):
        out, text = run([("meta", "string")], [{"pincode": 400001, "latitude": 19.076, "qty": 3}])
        got = json.loads(out["meta"])
        self.assertEqual(got["qty"], 3)
        self.assertNotIn("400001", text)
        self.assertNotIn("19.076", text)

    def test_a_contact_column_with_one_landline_is_still_replaced(self):
        plan = W.classify_column("contact", "integer", [9876543210, 9123456789, 2223456789], set())
        self.assertEqual(plan["kind"], "Phone")

    def test_lowercase_codes_are_not_a_pan_unless_labelled(self):
        out, _ = run([("ref_code", "string")], ["batch2024a"])
        self.assertEqual(out["ref_code"], "batch2024a")
        out, text = run([("remarks", "string")], ["PAN: abcpe1234f"])
        self.assertNotIn("abcpe1234f", text)


class ThirdReviewTest(TestCase):
    """Cases from the PR #2 review: names next to JSON-like text, names with digits, ids that are phones,
    date of birth, JSON keys in name spreading, column order."""

    def test_a_bracketed_value_does_not_turn_a_company_column_into_text(self):
        out = W.anonymize_query_data(
            {
                "columns": [{"name": "vendor_name", "type": "string"}],
                "rows": [{"vendor_name": "[Blocked] Sample Traders"}, {"vendor_name": "Demo Steels"}],
            },
            "",
        )["rows"]
        self.assertEqual([r["vendor_name"] for r in out], ["Company_1", "Company_2"])

    def test_names_with_digits_are_names_and_codes_are_not(self):
        values = ["Unit 2 Sample Traders", "24x7 Logistics Pvt Ltd", "Demo Steel"]
        self.assertEqual(plan("legal_label", "string", values)["kind"], "Name")
        self.assertEqual(plan("batch", "string", ["B2024A", "C2025B", "D1999Z"])["action"], "scan")

    def test_a_phone_column_named_like_an_id(self):
        out, text = run([("whatsapp_id", "string")], ["9876543210"])
        self.assertNotIn("9876543210", text)
        self.assertEqual(plan("whatsapp_message_id", "string", ["wamid.HBgM"])["action"], "keep")

    def test_date_of_birth_is_replaced(self):
        for column, col_type in [("date_of_birth", "date"), ("dob", "string"), ("birth_date", "datetime")]:
            with self.subTest(column=column):
                out, text = run([(column, col_type)], ["1990-02-03"])
                self.assertNotIn("1990-02-03", text)

    def test_name_spreading_leaves_json_keys_and_quoted_values_alone(self):
        out = W.anonymize_query_data(
            {
                "columns": [{"name": "name", "type": "string"}, {"name": "notes", "type": "string"}],
                "rows": [
                    {"name": "Raw Material", "notes": json.dumps({"raw_material": 5, "a": "Raw", "b": "Material"})}
                ],
            },
            "select name from things",
        )["rows"][0]
        self.assertEqual(json.loads(out["notes"]), {"raw_material": 5, "a": "Raw", "b": "Material"})

    def test_one_company_one_placeholder_whatever_the_column_order(self):
        out = W.anonymize_query_data(
            {
                "columns": [
                    {"name": "name", "type": "string"},
                    {"name": "vendor_name", "type": "string"},
                    {"name": "remarks", "type": "string"},
                ],
                "rows": [
                    {
                        "name": "Sample Traders Ltd",
                        "vendor_name": "Sample Traders Ltd",
                        "remarks": "Sample Traders Ltd late",
                    }
                ],
            },
            "",
        )["rows"][0]
        self.assertEqual(out, {"name": "Company_1", "vendor_name": "Company_1", "remarks": "Company_1 late"})


class PythonTwoTest(TestCase):
    def test_a_mostly_name_like_column_is_tokenized(self):
        # 23 of 28 values look like names: 0.82 >= 0.6 (true division, not 23 / 28 == 0 on Python 2)
        values = ["example.com"] * 21 + ["abc_def_ghi"] * 5 + ["a.example.com"] * 2 + [None] * 72
        self.assertTrue(W.looks_name_like(values))
        self.assertEqual(W.classify_column("tenant", "string", values, set())["kind"], "Name")
