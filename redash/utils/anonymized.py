# -*- coding: utf-8 -*-
"""
"Download as Anonymized CSV File": the query result as a CSV with identity data replaced by tokens
(Company_1, Person_1, Email_1, PAN_1 ...) and secrets removed, so it can be shared outside Redash
(Slack, tickets, AI tools) without leaking customer data.

Rules come from procol-backend's schema and migrations. When unsure, text is scanned or replaced,
never kept: a wrong token costs a re-run, a wrong keep leaks.
"""
# Python 2.7 (Redash 7): built-in `re` (no `regex` package), `six` for text, OrderedDict for JSON key order.
from __future__ import absolute_import, division, unicode_literals

import json
import re
import unicodedata
from collections import OrderedDict
from datetime import datetime

import six

IGNORE = re.IGNORECASE
ASCII = getattr(re, "ASCII", 0)  # Python 2 `re` is ASCII by default
UNICODE = re.UNICODE
# Combining marks (\p{M}): Hindi vowel signs and viramas (श्री, गणेश). Python 2 `\w` does not match them,
# so without this a Hindi name is cut into pieces and never seen as a name.
MARKS = "".join(six.unichr(c) for c in range(0x300, 0x10000) if unicodedata.category(six.unichr(c)).startswith("M"))

# Tables whose `name` column is a product / config name, needed to debug.
# Not here on purpose: companies, company_leads, sb_users, contracts, teams, pinboards,
# pinboard_queries, broadcast_lists, buyer_hubs (free text that often names a client).
SAFE_NAME_TABLES = frozenset(
    [
        "products",
        "product_categories",
        "product_qualities",
        "units",
        "templates",
        "procol_teams",
        "procol_modules",
        "permissions",
        "tags",
        "widgets",
        "forms",
        "zones",
        "cities",
        "states",
        "countries",
        "custom_attributes",
        "approval_conditions",
        "approvals",
        "master_configurations",
        "app_configurations",
        "apmc_configurations",
        "machineries",
        "certificates",
        "chart_visualizations",
        "trends_products",
        "pinboard_query_filters",
        "active_storage_attachments",
    ]
)

# Tables whose `name` is a company or a person: the token says which (Company_1, Person_1).
COMPANY_TABLES = frozenset(["companies", "company_leads", "sb_companies", "buyer_hubs", "api_clients"])
PERSON_TABLES = frozenset(["users", "sb_users"])

# Identity numbers that look like ids (`upi_id`, `passport_no`): checked before any id rule.
SENSITIVE_IDS = [
    (re.compile(r"^(gstin|gst_in)(_?(id|no|num|number))?$|^gst_?(id|no|num|number)$", IGNORE), "GSTIN"),
    (re.compile(r"^pan_?(id|no|num|number|card)?$", IGNORE), "PAN"),
    (re.compile(r"^aadh?aa?r_?(id|no|num|number|card)?$", IGNORE), "Aadhaar"),
    (
        re.compile(
            r"^(upi|vpa)_?(id|address)?$|^(passport|uan|driving_licen[cs]e|dl|voter)_?(id|no|num|number|code)?$"
            r"|^(cheque|check|utr)_?(no|num|number)$|^reference_number$|^(tax|vat|trn)_?(no|num|number|id)$",
            IGNORE,
        ),
        "Value",
    ),
    (re.compile(r"^(cell|landline|alternate_?phone|alt_?mobile)_?(no|num|number)?$", IGNORE), "Phone"),
    (
        re.compile(
            r"^(vehicle|truck|lorry|veh|gaadi)_?(no|num|number|reg_?no|registration_?(no|number)?)?$"
            r"|_(vehicle|truck)_?(no|number)$",
            IGNORE,
        ),
        "Vehicle",
    ),
    # Registration and licence numbers on vendor certificates: Udyam (MSME), FSSAI, IEC, CIN, TAN, LDC,
    # trade / drug / factory licences. `certificate_id` (a foreign key) does not match.
    (
        re.compile(
            r"^(udyam|udyog_?aadhaa?r|msme|fssai|iec|cin|llpin|tan|ldc)"
            r"(_?(id|no|num|number|code|reg_?no|registration_?(no|number)?|certificate_?(no|number)?"
            r"|licen[cs]e_?(no|number)?))?$"
            r"|^((trade|drug|factory|shop|pollution|labou?r|gmp|iso|import|export)_)?"
            r"(certificate|cert|licen[cs]e|registration|reg)_?(no|num|number|code)$|^licen[cs]e_?id$",
            IGNORE,
        ),
        "Certificate",
    ),
    (re.compile(r"^(device_?id|imei)$", IGNORE), "Value"),
]

# The name of an uploaded file ("GST Certificate - <company>.pdf") often holds the company's name.
FILE_NAME_RE = re.compile(
    r"^(file_?name|original_?file_?name|attachment_?name|document_?name|file_?label|blob_?name)$", IGNORE
)

# (regex on the column name, kind). Checked in order, first match wins.
SENSITIVE_COLUMNS = [
    (re.compile(r"(^|_)e_?mails?($|_)|email_extension|^to$|^from$|^recipient$", IGNORE), "Email"),
    (re.compile(r"phone|mobile|(^|_)mob($|_)|whatsapp|contact_?(no|number)|(^|_)tel($|_)", IGNORE), "Phone"),
    (re.compile(r"gstin|gst_?(no|num|number)|gst_in", IGNORE), "GSTIN"),
    (re.compile(r"(^|_)pan(_?no|_?num|_?number)?$", IGNORE), "PAN"),
    (re.compile(r"aadh?aa?r", IGNORE), "Aadhaar"),
    (re.compile(r"ifsc", IGNORE), "IFSC"),
    (
        re.compile(
            r"account_?(no|num|number)|(^|_)account$|bank_?(ac|account|name|details)|(^|_)acc_?no|iban", IGNORE
        ),
        "Account",
    ),
    (re.compile(r"(^|_)ip($|_)|ip_address|ip_used|ip_info", IGNORE), "IP"),
    (
        re.compile(
            r"address|street|pin_?code|(^|_)pin($|_)|postal|zip_?code|(^|_)zip($|_)|landmark|coordinates|latitude"
            r"|longitude",
            IGNORE,
        ),
        "Address",
    ),
    (re.compile(r"^(domain|website)$|_domain$|_website$", IGNORE), "Value"),
    (
        re.compile(
            r"password|passwd|(^|_)token($|_|s$)|tokens$|secret|(^|_)otp($|_)|api_?key|app_?key|app_?secret"
            r"|cookie|signature|verification_code|push_tokens?",
            IGNORE,
        ),
        "Secret",
    ),
]

# Credentials whose names end like a config key or an id (app_key, api_key, a text session_id):
# removed even though NOT_IDENTITY_RE would keep `_key` and `_id` columns. A numeric session_id
# is a foreign key and stays.
CREDENTIAL_RE = re.compile(
    r"^(api|app|secret|private|access|client|encryption|signing|master)_?key$"
    r"|_(api|app|secret|private|access|encryption|signing)_?key$|^session_?(id|key)$",
    IGNORE,
)

# Identity-looking names that are flags, counts, ids or config (users.is_phone_verified,
# countries.phone_prefix, sessions.token_type, email_template_id, otp_attempts ...).
NOT_IDENTITY_RE = re.compile(
    r"^(is|has|should|can|send|allow)_|_(verified|sent|length|prefix|count|enabled|allowed|id|ids|type|types|status"
    r"|version|attempts|at|on|date|template|flag|mode|limit|config|key|setting|settings)$|^total_",
    IGNORE,
)
# Places and catalogue words, not people: "Mumbai", "Raw Material". Scanned, never replaced as names,
# both bare (`city`) and as `<word>_name` (`city_name`).
CATALOGUE_WORDS = (
    r"category|commodity|city|country|zone|plant|location|warehouse|department|division|grade|material|product"
    r"|service|family|variant|section|module|workflow"
)
SAFE_NAME_RE = re.compile(
    r"^(" + CATALOGUE_WORDS + r"|template|unit|uom|item|form|widget|field|attribute|tag|state|currency|status|event"
    r"|stage|step|quality|lot|column|tab|report|approval|condition|permission|role|resource|class|job|queue|worker"
    r"|table|key|file|document|attachment|sheet|cost_center|wbs|line|visualization|chart|machinery|certificate"
    r"|selling_city|buying_city|buying_zone|buying_location|selling_location|source|channel|bucket|model"
    r"|specification|spec)_?names?$",
    IGNORE,
)
PERSON_RE = re.compile(
    r"^(first|last|middle|full|given|family|display)_?name$|^user_?name$|^username$"
    r"|^(user|person|contact|owner|creator|approver|requester|requestor|assignee|evaluator|employee|member|sender"
    r"|receiver|recipient|author|reviewer|signatory|poc|spoc|whodunnit)(_?name)?$"
    r"|^(created|updated|approved|assigned|requested|submitted|modified|reviewed)_by(_name)?$"
    r"|_(user|person|owner|approver|requester|evaluator|creator)_?name$",
    IGNORE,
)
COMPANY_RE = re.compile(
    r"^(company|vendor|buyer|bidder|supplier|seller|firm|client|customer|organi[sz]ation|org|broker|transporter"
    r"|manufacturer|dealer|party|legal_entity|participant|beneficiary|payee)(_?name)?$"
    r"|_(company|vendor|buyer|bidder|supplier|seller|firm|client|customer|broker)_?name$"
    r"|^(company|vendor|buyer|supplier|seller|firm|client)_(display|legal|trade|short)_?name$",
    IGNORE,
)
# Free text: scanned. Checked before KEEP_RE so `price_comment` or `stage_remarks` are not kept.
TEXT_SCAN_RE = re.compile(
    r"remark|description|message|comment|note|reason|body|detail|text|title|subject|error|log|payload|params|data"
    r"|json|response|request|header|summary|content|query|url|path|host|object|misc|info|meta|extra|context|answer"
    r"|value|changes|attributes|options|properties|config",
    IGNORE,
)
KEEP_RE = re.compile(
    r"^(id|ids|ref|ref_?id|uuid|no|code|number|status|date|time|type|kind|state|role|level|stage|step|priority|mode"
    r"|method|action|event|year|month|week|day|hour|index|idx|lot|round|line|line_?item|currency|uom|unit|gst|rank"
    r"|score|version|sequence|position|count|qty|quantity|amount|price|rate|total|percent|percentage|duration|bytes"
    r"|size|response_code|vendor_code|erp_code|sap_code|item_code|plant_code)$"
    r"|(_id|_ids|_ref|_uuid|_no|_code|_number|_status|_at|_on|_date|_time|_type|_kind|_level|_mode|_count|_qty"
    r"|_quantity|_amount|_price|_rate|_total|_percent|_percentage|_gst|_rank|_score|_version|_sequence|_position|_state"
    r"|_duration|_ms|_sec|_secs|_seconds|_bytes|_size|_length|_uom|_currency|_flag|_verified|_enabled)$"
    r"|^(is|has|can|should)_",
    IGNORE,
)
SAFE_WORD_RE = re.compile(r"^(" + CATALOGUE_WORDS + r"|region|district|segment|brand|make)$", IGNORE)
DATE_OF_BIRTH_RE = re.compile(r"^(dob|d_o_b|date_?of_?birth|birth_?date|birthday)$", IGNORE)
ID_SUFFIX_RE = re.compile(
    r"(_id|_ids|_uuid|_ref|_at|_on|_date|_type|_status|_code|_no|_number|_count|_version|_kind|_mode)$", IGNORE
)

REMOVED = "[removed]"
NUMBER_TYPES = six.integer_types + (float,)


def _full(pattern, s):
    m = pattern.match(s)
    return bool(m) and m.end() == len(s)


def _text(v):
    """Text of a cell as JSON writes it (true, 3 rather than True, 3.0), so equal values compare equal."""
    if v is None:
        return ""
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, float):
        # repr, as the plain CSV writes it: Python 2's str keeps only 12 digits (1234567.89101)
        return six.text_type(int(v)) if v.is_integer() else six.text_type(repr(v))
    if isinstance(v, (dict, list)):
        return _json(v)
    return six.text_type(v)


def _json(v):
    return json.dumps(v, ensure_ascii=False, separators=(",", ":"))


# ── checksums ────────────────────────────────────────────────────────────────
VD = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9],
    [1, 2, 3, 4, 0, 6, 7, 8, 9, 5],
    [2, 3, 4, 0, 1, 7, 8, 9, 5, 6],
    [3, 4, 0, 1, 2, 8, 9, 5, 6, 7],
    [4, 0, 1, 2, 3, 9, 5, 6, 7, 8],
    [5, 9, 8, 7, 6, 0, 4, 3, 2, 1],
    [6, 5, 9, 8, 7, 1, 0, 4, 3, 2],
    [7, 6, 5, 9, 8, 2, 1, 0, 4, 3],
    [8, 7, 6, 5, 9, 3, 2, 1, 0, 4],
    [9, 8, 7, 6, 5, 4, 3, 2, 1, 0],
]
VP = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9],
    [1, 5, 7, 6, 2, 8, 3, 0, 9, 4],
    [5, 8, 0, 3, 7, 9, 6, 1, 4, 2],
    [8, 9, 1, 6, 0, 4, 3, 5, 2, 7],
    [9, 4, 5, 3, 1, 2, 6, 8, 7, 0],
    [4, 2, 8, 6, 5, 7, 3, 9, 0, 1],
    [2, 7, 9, 3, 8, 0, 6, 4, 1, 5],
    [7, 0, 4, 6, 9, 1, 3, 2, 5, 8],
]


def verhoeff_valid(digits):
    c = 0
    for i, d in enumerate(reversed(digits)):
        c = VD[c][VP[i % 8][int(d)]]
    return c == 0


# ── tokens ───────────────────────────────────────────────────────────────────
SEPARATORS_RE = re.compile(r"[\s/().-]")
SPACES_RE = re.compile(r"\s+")
NOT_DIGIT_RE = re.compile(r"\D")


def _normalize(prefix, original):
    """(prefix, value to compare): one phone, plate or Aadhaar written several ways is one value."""
    compact = SEPARATORS_RE.sub("", original)
    if prefix == "Phone":
        digits = _digits(original)
        if compact.lstrip("+").isdigit() and len(digits) >= 10:
            # +91 90000 00000, 09000000000, 919000000000 and 9000000000 are one phone
            indian = len(digits) == 10 or digits[:-10] in ("0", "91", "091")
            return prefix, digits[-10:] if indian and digits[-10] in "6789" else compact
    elif prefix in ("Vehicle", "Aadhaar"):
        return prefix, compact.upper()
    elif prefix == "Value":
        # tax_no, vat_no ... hold a GSTIN or a PAN more often than not: say which
        if _full(GSTIN_RE, original):
            return "GSTIN", original
        if _full(PAN_RE, original):
            return "PAN", original
    return prefix, original


class State:
    """Tokens of one file: the same value gets the same token everywhere in it."""

    def __init__(self):
        self.maps = {}
        self.counters = {}
        self.originals = OrderedDict()  # placeholder -> original value, for the spread to free text
        # text already scanned in this file -> its output: the same remark, status or JSON key comes back
        # in many rows and columns, and once its tokens exist the output cannot change
        self.scanned = {}
        self.cells = {}
        self.light = {}
        self.plans = {}  # (key, value, identity) -> plan, for values inside JSON

    def key_plan(self, key, value, identity):
        if not isinstance(value, six.string_types + NUMBER_TYPES) or len(_text(value)) > 200:
            return key_plan(key, value, identity)
        k = (key, value, identity)
        p = self.plans.get(k)
        if p is None:
            p = self.plans[k] = key_plan(key, value, identity)
        return p

    def token(self, kind, raw):
        if kind == "File":
            return self.file_token(raw)
        prefix, original = _normalize(kind, _text(raw).strip())
        norm = SPACES_RE.sub(" ", original).lower()
        if prefix == "Name":
            # a name already known as a company or a person keeps that placeholder
            for known in ("Company", "Person"):
                if norm in self.maps.get(known, {}):
                    return self.maps[known][norm]
        seen = self.maps.setdefault(prefix, {})
        if norm not in seen:
            self.counters[prefix] = self.counters.get(prefix, 0) + 1
            seen[norm] = "{}_{}".format(prefix, self.counters[prefix])
            self.originals[seen[norm]] = original
        return seen[norm]

    def file_token(self, link, name=None):
        """File_N plus the extension (File_3.pdf). The query string (a signature) is not part of the file."""
        base = _text(link).strip().split("?")[0]
        seen = self.maps.setdefault("File", {})
        if base.lower() not in seen:
            self.counters["File"] = self.counters.get("File", 0) + 1
            seen[base.lower()] = "File_{}".format(self.counters["File"])
            self.originals[seen[base.lower()]] = base
        ext = FILE_EXT_RE.search(name or base)
        return seen[base.lower()] + (ext.group(0).lower() if ext else "")


# ── free-text scan ───────────────────────────────────────────────────────────
URL_SECRET_RE = re.compile(
    r"([?&](?:X-Amz-Signature|X-Amz-Credential|X-Amz-Security-Token|signature|sig|token|access_token|api_key|apikey"
    r"|key|otp|password)=)[^&\s\"'<>]+",
    IGNORE | ASCII,
)
JSON_SECRET_RE = re.compile(
    r"([\"']?(?:password|passwd|access_token|refresh_token|auth_token|token|secret|api_key|apikey|app_secret|app_key"
    r"|otp|verification_code|push_token|cookie|authorization)[\"']?\s*(?:=>|:|=)\s*)(\"[^\"]*\"|'[^']*'|[^\s,;}&]+)",
    IGNORE | ASCII,
)
BEARER_RE = re.compile(r"\b(Bearer|Basic|Token)\s+[A-Za-z0-9._~+/=-]{8,}", ASCII)
# A file kept inside a cell as base64 (an uploaded report stored as an encoded xlsx):
# decoded, it is the raw file with every name and number in it, so it is removed, not scanned.
ENCODED_RE = re.compile(r"[A-Za-z0-9+/]{200,}={0,2}", ASCII)
# Links to uploaded files (certificates, invoices, photos): the path names the company and, signed,
# the link opens the file.
FILE_TYPES = r"pdf|jpe?g|png|gif|webp|heic|tiff?|xlsx?|xlsm|csv|docx?|pptx?|zip|rar|7z|msg|eml|txt"
# Bounded lengths (host 256, link 2048, the usual URL limit): unbounded, a long run of links is read to its
# end from every "http" in it, and its time grows with the square of its length.
STORAGE_HOST = (
    r"https?://[^\s\"'<>]{0,256}(?:amazonaws\.com|storage\.googleapis\.com|blob\.core\.windows\.net|cloudfront\.net)/"
)
QUERY_STRING = r"(?:\?[^\s\"'<>]*)?"
FILE_EXT_RE = re.compile(r"\.(" + FILE_TYPES + r")$", IGNORE)
FILE_URL_RE = re.compile(
    # a storage link whose path holds spaces ("GST Certificate - <company>.pdf"), up to its file type
    STORAGE_HOST + r"[^\"'<>\n,]{0,120}?\.(?:" + FILE_TYPES + r")" + QUERY_STRING + r"(?![\w.])"
    # any other storage link
    + r"|" + STORAGE_HOST + r"[^\s\"'<>]*"
    # a link to a file anywhere else
    + r"|https?://[^\s\"'<>?]{1,2048}\.(?:" + FILE_TYPES + r")" + QUERY_STRING,
    IGNORE | ASCII,
)
# Indian number plates (MH12AB1234, MH 12 A 1234, KA-01-AB-1234, 22BH1234AA). Only real state codes,
# so product codes such as MS40NB1234 are left alone.
VEHICLE_RE = re.compile(
    r"\b(?:AN|AP|AR|AS|BR|CG|CH|DD|DL|DN|GA|GJ|HP|HR|JH|JK|KA|KL|LA|LD|MH|ML|MN|MP|MZ|NL|OD|OR|PB|PY|RJ|SK|TN|TR|TS"
    r"|UK|UP|WB)[ /-]?\d{1,2}[ /-]?(?P<series>[A-Z]{1,3})[ /-]?\d{4}\b|\b\d{2}[ -]?BH[ -]?\d{4}[ -]?[A-Z]{1,2}\b",
    ASCII,
)
# Document numbers shaped like a plate: MH-01-INV-2023, GJ 24 PO 1001.
DOCUMENT_SERIES = frozenset(["INV", "PO", "PR", "SO", "GRN", "DOC", "REF", "ORD", "DN", "CN", "QT", "RFQ", "BOQ"])
UDYAM_RE = re.compile(r"\bUDYAM-[A-Z]{2}-\d{2}-\d{7}\b", IGNORE | ASCII)
UDYOG_AADHAAR_RE = re.compile(r"\b[A-Z]{2}\d{2}[A-Z]\d{7}\b", ASCII)
CIN_RE = re.compile(r"\b[LU]\d{5}[A-Z]{2}\d{4}[A-Z]{3}\d{6}\b", ASCII)
TAN_RE = re.compile(r"\b[A-Z]{4}\d{5}[A-Z]\b", ASCII)
FSSAI_LABEL_RE = re.compile(r"\b((?:fssai|licen[cs]e)[^0-9\n]{0,25})(\d{14})\b", IGNORE | ASCII)
JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b", ASCII)
# The part before @ is bounded (255, well above RFC 5321's 64, for long bounce addresses): unbounded, a long
# "a.a.a..." cell is read again from every dot, and its time grows with the square of its length.
EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]{1,255}@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+\b", ASCII)
# A UPI ID (rahul.sharma@okaxis): like an email, but a lowercase handle and no dot after the @ (emails
# are already replaced; "PO@Hazira" is not a UPI ID, nor "123@ab=..." in a cookie).
UPI_RE = re.compile(r"(?<![\w.-])[\w.-]{2,64}@[a-z]{2,32}(?![\w@=-]|\.\w)", ASCII)
GSTIN_RE = re.compile(r"\b[0-3][0-9][A-Z]{5}[0-9]{4}[A-Z][0-9A-Z]Z[0-9A-Z]\b", IGNORE | ASCII)
PAN_RE = re.compile(r"\b[A-Z]{3}[ABCFGHJLPTK][A-Z][0-9]{4}[A-Z]\b", ASCII)
# "pan abcpe1234f": small letters are a PAN only next to the word, so codes like batch2024a stay.
PAN_LABEL_RE = re.compile(
    r"\b(pan\b[^A-Za-z0-9\n]{0,12})([A-Z]{3}[ABCFGHJLPTK][A-Z][0-9]{4}[A-Z])\b", IGNORE | ASCII
)
IFSC_RE = re.compile(r"\b[A-Z]{4}0[A-Z0-9]{6}\b", ASCII)
AADHAAR_RE = re.compile(r"\b[2-9][0-9]{3}[ -][0-9]{4}[ -][0-9]{4}\b", ASCII)
AADHAAR_LABEL_RE = re.compile(r"\b((?:aadh?aa?r|uid)[^0-9\n]{0,20})([2-9][0-9]{11})\b", IGNORE | ASCII)
ACCOUNT_RE = re.compile(
    r"\b(a/c|acc(?:ount)?\.?\s*(?:no|number|num)?\.?|account_number|acc_no)([\"']?\s*[:#=-]?\s*[\"']?)(\d{9,18})\b",
    IGNORE | ASCII,
)
# An Indian mobile number (98765 43210), and what may come before it (+91, 91, 0).
MOBILE = r"[6-9]\d{4}[\s-]?\d{5}"
MOBILE_PREFIX = r"(?:\+?91[\s-]?|0)?"
IN_PHONE_RE = re.compile(r"(?<![\w+])" + MOBILE_PREFIX + MOBILE + r"(?!\d)", ASCII)
# A bare 10-digit number right after an id label is the id, not a phone: "RFQ 7012345678", "PO# 9000123456".
ID_LABEL_RE = re.compile(
    r"(?:\b(?:rfq|rfx|po|pr|so|order|invoice|inv|ticket|tr|grn|bill|doc|ref|sap)\b\.?|#)" r"\s*[:#-]?\s*$",
    IGNORE,
)
# A phone that is clearly one: after a phone word ("Mobile No. 98...") or with +91. These are also
# replaced in kept columns (codes, references), where a bare 10-digit number is left alone.
LABELLED_PHONE_RE = re.compile(
    r"\b((?:call|ph(?:one)?|mob(?:ile)?|tel|whatsapp|contact)\b[^0-9\n]{0,12})(" + MOBILE_PREFIX + MOBILE + r")(?!\d)",
    IGNORE | ASCII,
)
PLUS91_PHONE_RE = re.compile(r"\+91[\s-]?" + MOBILE + r"(?!\d)", ASCII)
INTL_PHONE_RE = re.compile(r"(?<![\w+])\+(?!91)\d{1,3}[\s.-]?(?:\(?\d{1,5}\)?[\s.-]?){2,5}\d{2,5}\b", ASCII)
IPV4_RE = re.compile(r"\b(?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3}\b", ASCII)
SECRET_SCHEME_RE = re.compile(r"^(Bearer|Basic|Token)$")


def _digits(s):
    return NOT_DIGIT_RE.sub("", s)


def _json_secret(m):
    label, v = m.group(1), m.group(2)
    if SECRET_SCHEME_RE.match(v):
        return m.group(0)
    return label + (v[0] + REMOVED + v[0] if v[0] in "\"'" else REMOVED)


def _phone(state, m):
    if _digits(m.group(0)) == m.group(0) and ID_LABEL_RE.search(m.string, max(0, m.start() - 16), m.start()):
        return m.group(0)
    return state.token("Phone", m.group(0))


def _intl_phone(state, m):
    return state.token("Phone", m.group(0)) if len(_digits(m.group(0))) >= 10 else m.group(0)


def _vehicle(state, m):
    return m.group(0) if m.group("series") in DOCUMENT_SERIES else state.token("Vehicle", m.group(0))


def _aadhaar(state, m):
    digits = _digits(m.group(0))
    return state.token("Aadhaar", digits) if verhoeff_valid(digits) else m.group(0)


def _labelled(kind, check=None):
    def sub(state, m):
        if check and not check(m.group(2)):
            return m.group(0)
        return m.group(1) + state.token(kind, m.group(2))

    return sub


def _whole(kind):
    return lambda state, m: state.token(kind, m.group(0))


def _remove(state, m):
    return REMOVED


# What a text must contain for a rule to match at all, checked before running the rule: most cells
# have no "@", no link, no secret word and no run of 4 digits, and skipping a rule is much cheaper
# than running it. (s, lowercased s, digits: 0 none, 1 some, 2 four in a row) -> bool
DIGIT_RE = re.compile(r"[0-9]")
DIGIT_RUN_RE = re.compile(r"[0-9]{4}")
SECRET_WORDS = ("pass", "token", "secret", "key", "otp", "verification", "cookie", "authorization")


def _digits_in(s):
    return 2 if DIGIT_RUN_RE.search(s) else 1 if DIGIT_RE.search(s) else 0


def _has_digit(s, low, digit):
    return digit > 0


def _digit_run(s, low, digit):
    return digit == 2


def _has_at(s, low, digit):
    return "@" in s


# (pattern, replacement, also in light_scan, can match). Order matters: links and secrets first, then
# the formats that contain other formats (a GSTIN holds a PAN), then the loose ones (phones).
SCAN_RULES = [
    (ENCODED_RE, _remove, True, lambda s, low, digit: len(s) >= 200),
    (FILE_URL_RE, lambda state, m: state.file_token(m.group(0)), True, lambda s, low, digit: "http" in low),
    (URL_SECRET_RE, lambda state, m: m.group(1) + REMOVED, True, lambda s, low, digit: "=" in s),
    (
        BEARER_RE,
        lambda state, m: m.group(1) + " " + REMOVED,
        False,
        lambda s, low, digit: "Bearer" in s or "Basic" in s or "Token" in s,
    ),
    (
        JSON_SECRET_RE,
        lambda state, m: _json_secret(m),
        False,
        lambda s, low, digit: (":" in s or "=" in s) and any(w in low for w in SECRET_WORDS),
    ),
    (JWT_RE, _remove, True, lambda s, low, digit: "eyJ" in s),
    (EMAIL_RE, _whole("Email"), True, _has_at),
    (UPI_RE, _whole("Value"), False, _has_at),
    (GSTIN_RE, _whole("GSTIN"), True, _digit_run),
    (UDYAM_RE, _whole("Certificate"), True, _digit_run),
    (CIN_RE, _whole("Certificate"), True, _digit_run),
    (TAN_RE, _whole("Certificate"), False, _digit_run),
    (VEHICLE_RE, _vehicle, False, _digit_run),
    (UDYOG_AADHAAR_RE, _whole("Certificate"), False, _digit_run),
    (FSSAI_LABEL_RE, _labelled("Certificate"), False, _digit_run),
    (PAN_RE, _whole("PAN"), True, _digit_run),
    (PAN_LABEL_RE, _labelled("PAN"), True, _digit_run),
    (IFSC_RE, _whole("IFSC"), False, _has_digit),
    (AADHAAR_RE, _aadhaar, True, _digit_run),
    (AADHAAR_LABEL_RE, _labelled("Aadhaar", verhoeff_valid), False, _digit_run),
    (ACCOUNT_RE, lambda state, m: m.group(1) + m.group(2) + state.token("Account", m.group(3)), False, _digit_run),
    (LABELLED_PHONE_RE, _labelled("Phone"), True, _digit_run),
    (PLUS91_PHONE_RE, _whole("Phone"), True, _digit_run),
    (IN_PHONE_RE, _phone, False, _digit_run),
    (INTL_PHONE_RE, _intl_phone, False, lambda s, low, digit: digit > 0 and "+" in s),
    (IPV4_RE, _whole("IP"), False, lambda s, low, digit: digit > 0 and "." in s),
]
LIGHT_RULES = [(pattern, sub, can_match) for pattern, sub, light, can_match in SCAN_RULES if light]
TEXT_RULES = [(pattern, sub, can_match) for pattern, sub, light, can_match in SCAN_RULES]


def _apply(state, s, rules):
    low, digit = s.lower(), _digits_in(s)
    for pattern, sub, can_match in rules:
        if not can_match(s, low, digit):
            continue
        new = pattern.sub(lambda m: sub(state, m), s)
        if new != s:
            s, low, digit = new, new.lower(), _digits_in(new)
    return s


def scan_text(state, text):
    if text is None or text == "":
        return text
    s = _text(text)
    out = state.scanned.get(s)
    if out is None:
        out = state.scanned[s] = _apply(state, s, TEXT_RULES)
    return out


def light_scan(state, text):
    """
    Kept text (ids, codes, statuses) can still carry an identity value now and then: a GSTIN
    typed into vendor_code, an email or a labelled phone in a reference. Only strong formats are
    replaced here, so codes and numeric ids stay as they are.
    """
    if not isinstance(text, six.string_types) or text == "":
        return text
    out = state.light.get(text)
    if out is None:
        out = state.light[text] = _apply(state, text, LIGHT_RULES)
    return out


# Keys inside JSON / YAML / Ruby-hash text follow the same rules as column names: an "email"
# or "pan_no" key is replaced, a "name" key only inside an object that is about a person or
# company (it has contact or identity siblings), so product and field names stay.
IDENTITY_SIBLING_RE = re.compile(
    r"^(e_?mail|phone|mobile|contact.*|pan(_no)?|gst(in|_no)?|address.*|designation|first_name|last_name|company_id"
    r"|user_id|vendor_id|aadh?aa?r.*|ifsc.*|account_?(no|number)|bank_?name|city|pincode|owner_name)$",
    IGNORE,
)
IDENTITY_TEXT_RE = re.compile(
    r"\b(e_?mail|phone|mobile|pan_no|gst_no|gstin|address|first_name|last_name|contact_person|designation|ifsc"
    r"|account_number)\b",
    IGNORE,
)
# An uploaded file in JSON: {"label": "GST Certificate - <company>.pdf", "url": "https://...s3..."}
FILE_LINK_KEYS = frozenset(["url", "public_url", "file_url", "download_url", "signed_url"])
FILE_LABEL_KEYS = frozenset(["label", "name", "title", "file_name", "filename", "original_filename"])
# A bare 14-digit value in a form answer, or a bare 14-digit string under a key that says nothing
# (a row of a table answer), is a licence number (FSSAI): the question's label is in the form.
# Under an id-like key (order_no, *_id) it stays.
FORM_ANSWER_KEYS = frozenset(["value", "display_value", "answer", "response"])
LICENCE_NUMBER_RE = re.compile(r"^\d{14}$", ASCII)
MAX_DEPTH = 40


def _looks_like_timestamp(digits):
    """20240301123045 is a time, not a licence number."""
    try:
        return 2000 <= datetime.strptime(digits, "%Y%m%d%H%M%S").year <= 2099
    except ValueError:
        return False


def _is_number(v):
    return isinstance(v, NUMBER_TYPES) and not isinstance(v, bool)


def _replace(state, plan, v):
    """What a token or redact plan puts in place of the value; None when the value is kept or scanned."""
    if plan["action"] == "token":
        return state.token(plan["kind"] or "Value", v)
    if plan["action"] == "redact":
        return REMOVED
    return None


def key_plan(key, value, identity):
    k = _text(key)
    if k.lower() == "name":
        return _token_plan("Name") if identity else _scan_plan()
    p = classify_column(k, "integer" if _is_number(value) else "string", [value], frozenset())
    if p["kind"] == "Name" and not identity:
        return _scan_plan()
    return p


def anon_value(state, key, v, identity, depth):
    if v is None or isinstance(v, bool):
        return v
    if depth > MAX_DEPTH:
        # too deep to walk: scanned as text, never passed through unchanged
        try:
            return scan_text(state, _text(v))
        except RuntimeError:  # maximum recursion depth
            return REMOVED
    if isinstance(v, list):
        return [anon_value(state, key, x, identity, depth + 1) for x in v]
    if isinstance(v, dict):
        return anon_object(state, v, depth + 1)
    p = state.key_plan(key, v, identity)
    answer = _text(key).lower() in FORM_ANSWER_KEYS or (isinstance(v, six.string_types) and p["action"] == "scan")
    if p["action"] not in ("token", "redact") and answer:
        digits = _text(v).strip()
        if LICENCE_NUMBER_RE.match(digits) and not _looks_like_timestamp(digits):
            return state.token("Certificate", v)
    replaced = _replace(state, p, v)
    if replaced is not None:
        return replaced
    if isinstance(v, NUMBER_TYPES):
        return v
    if p["action"] == "keep":
        return light_scan(state, v)
    return deep_scan(state, v, depth + 1)


def anon_object(state, obj, depth):
    identity = any(IDENTITY_SIBLING_RE.match(_text(k)) for k in obj)
    link = next(
        (
            v
            for k, v in obj.items()
            if _text(k).lower() in FILE_LINK_KEYS and isinstance(v, six.string_types) and FILE_URL_RE.search(v)
        ),
        None,
    )
    out = OrderedDict()
    for k, v in obj.items():
        # a key can itself be data: approvals keyed by email, amounts keyed by vendor name
        key = base = scan_text(state, k) if isinstance(k, six.string_types) else k
        n = 1
        while key in out:  # two keys can become one token (Rahul@Acme.com, rahul@acme.com): keep both values
            n += 1
            key = "{} ({})".format(base, n)
        if link and _text(k).lower() in FILE_LABEL_KEYS and isinstance(v, six.string_types) and v:
            out[key] = state.file_token(link, v)
        else:
            out[key] = anon_value(state, k, v, identity, depth)
    return out


# 'key': 'value' | "key" => "value" | key: value (YAML line). Values of identity keys are
# replaced; the rest is left to scan_text.
# A key starts at the start of a word (`2email: "x"` is not a key): trying one at every letter of a long
# word takes time that grows with the square of its length.
KV_QUOTED_RE = re.compile(r"([\"']?)(?<!\w)([A-Za-z_][\w]*)\1(\s*(?::|=>|=)\s*)u?([\"'])((?:\\.|(?!\4)[^\\\n])*)\4", ASCII)
# The indent is spaces and tabs only: with \s it also took blank lines, and text with a ":" and many
# blank lines took time that grows with the cube of its length.
KV_YAML_RE = re.compile(r"^([ \t]*-?[ \t]*)([A-Za-z_][\w]*)(:[ \t]+)(?![\"'{\[|>-])([^\n]+)$", re.M | ASCII)


def kv_text(state, text):
    if ":" not in text and "=" not in text:
        return text  # no `key: value` or `key => value` in it
    identity = bool(IDENTITY_TEXT_RE.search(text))

    def sub(key, val):
        return _replace(state, key_plan(key, val, identity), val)

    def quoted(m):
        q, key, sep, vq, val = m.group(1, 2, 3, 4, 5)
        r = None if val == "" else sub(key, val)
        return m.group(0) if r is None else q + key + q + sep + vq + r + vq

    def yaml(m):
        lead, key, sep, val = m.group(1, 2, 3, 4)
        r = sub(key, val.strip())
        return m.group(0) if r is None else lead + key + sep + r

    return KV_YAML_RE.sub(yaml, KV_QUOTED_RE.sub(quoted, text))


def deep_scan(state, value, depth=0):
    """Free text, JSON, YAML or Ruby-hash text: identity keys first, then the patterns."""
    if value is None or value == "":
        return value
    if isinstance(value, dict):
        return _json(anon_object(state, value, depth))
    if isinstance(value, list):
        return _json(anon_value(state, "_", value, False, depth))
    s = _text(value)
    t = s.strip()
    if (t[:1] == "{" and t.endswith("}")) or (t[:1] == "[" and t.endswith("]")):
        try:
            parsed = json.loads(t, object_pairs_hook=OrderedDict)
        except (ValueError, RuntimeError):
            parsed = None  # not JSON (Ruby hash or text), or nested too deep to load
        if isinstance(parsed, (dict, list)):
            # same rules as a jsonb value: key by key, each string scanned on its own
            return deep_scan(state, parsed, depth)
    return scan_text(state, kv_text(state, s))


# ── SQL tables (for the ambiguous `name` column) ─────────────────────────────
NOT_TABLES = frozenset(
    ["lateral", "unnest", "select", "generate_series", "jsonb_array_elements", "json_array_elements"]
)
FROM_RE = re.compile(
    r"\bfrom\s+([\s\S]*?)(?=\bwhere\b|\b(?:inner|left|right|full|cross)?\s*join\b|\bgroup\s+by\b|\border\s+by\b"
    r"|\blimit\b|\bunion\b|\bhaving\b|\bwindow\b|\)|;|\Z)",
    IGNORE,
)
JOIN_RE = re.compile(r"\bjoin\s+(?!\()(?:lateral\s+)?(\"?[a-zA-Z_][\w.]*\"?)", IGNORE)
TABLE_RE = re.compile(r"^[a-z_][\w]*$")


def strip_sql_comments(sql):
    return re.sub(r"/\*[\s\S]*?\*/", " ", re.sub(r"--[^\n]*", " ", sql or ""))


def extract_tables(sql):
    out = set()
    clean = strip_sql_comments(sql)

    def add(raw):
        words = re.sub(r"^only\s+", "", raw.strip(), flags=IGNORE).split()
        if not words:
            return
        t = words[0].replace('"', "").split(".")[-1].lower()
        if TABLE_RE.match(t) and t not in NOT_TABLES:
            out.add(t)

    for m in FROM_RE.finditer(clean):
        if not re.match(r"\s*\(", m.group(1)):
            for part in m.group(1).split(","):
                add(part)
    for m in JOIN_RE.finditer(clean):
        add(m.group(1))
    return out


# ── column classification ────────────────────────────────────────────────────
NAME_LIKE_RE = re.compile(r"^[^\W\d_](?:[^\W_]|[" + MARKS + r".&'()/,\- ]){1,79}$", UNICODE)
SHORT_NUMBER_RE = re.compile(r"^-?[\d,]*\.?\d+(e[+-]?\d+)?$", IGNORE | ASCII)
STRUCTURED_RE = re.compile(r"^\s*[{\[]|^---\s")


def _non_empty(values, limit=200):
    """Up to `limit` values that are not empty; stops early instead of reading every row."""
    out = []
    for v in values:
        if v is None or (isinstance(v, six.string_types) and not v.strip()):
            continue
        out.append(v)
        if len(out) == limit:
            break
    return out


def _share(values, test):
    sample = _non_empty(values)
    return bool(sample) and sum(1 for v in sample if test(_text(v).strip())) / len(sample) >= 0.6


def _is_name(s):
    """A name: letters first, at most 8 words; digits only in names of several words ("Unit 2 Traders")."""
    words = s.split()
    return bool(NAME_LIKE_RE.match(s)) and len(words) <= 8 and (len(words) > 1 or not any(c.isdigit() for c in s))


def looks_name_like(values):
    return _share(values, _is_name)


def looks_like_proper_names(values):
    """Names like "Test User": several words, starting with a capital. Status words ("active") are not."""
    return _share(values, lambda s: _is_name(s) and s[0].isupper() and len(s.split()) > 1)


def _is_structured(v):
    if isinstance(v, (dict, list)):
        return True
    s = _text(v).strip()
    if s.startswith("---"):
        return True  # a YAML document (PaperTrail object_changes)
    if not STRUCTURED_RE.search(s):
        return False
    try:
        return isinstance(json.loads(s), (dict, list))
    except (ValueError, RuntimeError):  # RuntimeError: maximum recursion depth
        return False  # "[Blocked] Sample Traders" is a name, not JSON


def looks_structured(values):
    return any(_is_structured(v) for v in _non_empty(values, 50))


PHONE_NUMBER_RE = re.compile(r"^(?:91|0)?" + MOBILE + r"$", ASCII)


def looks_like_phones(values):
    """Numbers stored as numbers that are mostly Indian mobile numbers (a `contact` column)."""
    return _share(values, lambda s: bool(PHONE_NUMBER_RE.match(s)))


def looks_short_numeric(values):
    """Short numbers or decimals. Long digit runs (phones, Aadhaar, accounts) are not."""
    sample = [_text(v).strip() for v in _non_empty(values)]
    return bool(sample) and all(
        len(s) <= 32 and SHORT_NUMBER_RE.match(s) and ("." in s or len(_digits(s)) <= 8) for s in sample
    )


# A column plan: {"action": keep | token | scan | redact, "kind": placeholder prefix}.
def _token_plan(kind):
    return {"action": "token", "kind": kind}


def _keep_plan():
    return {"action": "keep", "kind": None}


def _scan_plan():
    return {"action": "scan", "kind": None}


def _redact_plan():
    return {"action": "redact", "kind": "Secret"}


class _NameFlags(object):
    """What a column or JSON key name says, worked out once per name: the same keys come back in every
    JSON cell of a result, and these ~20 regexes were most of the time spent on JSON-heavy results."""

    __slots__ = (
        "n",
        "dob",
        "credential",
        "file_name",
        "sensitive_id",
        "sensitive_column",
        "not_identity",
        "safe_name",
        "person",
        "company",
        "id_suffix",
        "text",
        "keep",
        "safe_word",
    )

    def __init__(self, n):
        self.n = n
        self.dob = bool(DATE_OF_BIRTH_RE.search(n))
        self.credential = bool(CREDENTIAL_RE.search(n))
        self.file_name = bool(FILE_NAME_RE.search(n))
        self.sensitive_id = next((kind for pattern, kind in SENSITIVE_IDS if pattern.search(n)), None)
        self.sensitive_column = next((kind for pattern, kind in SENSITIVE_COLUMNS if pattern.search(n)), None)
        self.not_identity = bool(NOT_IDENTITY_RE.search(n))
        self.safe_name = bool(SAFE_NAME_RE.search(n))
        self.person = bool(PERSON_RE.search(n))
        self.company = bool(COMPANY_RE.search(n))
        self.id_suffix = bool(ID_SUFFIX_RE.search(n))
        self.text = bool(TEXT_SCAN_RE.search(n))
        self.keep = bool(KEEP_RE.search(n))
        self.safe_word = bool(SAFE_WORD_RE.search(n))


_NAME_FLAGS = {}


def _name_flags(name):
    """Flags of a name, cached (bounded: JSON keys can be emails or ids, so the set of names is open)."""
    flags = _NAME_FLAGS.get(name)
    if flags is None:
        # Redash renames duplicate columns (name1, email1); `?column?` is an unnamed expression.
        n = re.sub(r"(?<=[a-z_])\d+$", "", _text(name or "").strip(), flags=IGNORE).lower()
        if len(_NAME_FLAGS) > 10000:
            _NAME_FLAGS.clear()
        flags = _NAME_FLAGS[name] = _NameFlags(n)
    return flags


def _identity_plan(f, numeric, values):
    if not numeric and f.credential:
        return _redact_plan()
    if not numeric and f.file_name:
        return _token_plan("File")
    if f.sensitive_id:
        return _token_plan(f.sensitive_id)
    kind = f.sensitive_column
    if kind is None:
        return None
    if f.not_identity:
        # whatsapp_id = 9876543210 is a phone; is_phone_verified, phone_prefix are not
        return _token_plan("Phone") if kind == "Phone" and looks_like_phones(values) else _keep_plan()
    if kind == "Secret":
        return _redact_plan()
    return _token_plan(kind)


def _name_plan(tables):
    if tables and tables <= SAFE_NAME_TABLES:
        return _scan_plan()
    if tables and tables <= COMPANY_TABLES:
        return _token_plan("Company")
    if tables and tables <= PERSON_TABLES:
        return _token_plan("Person")
    return _token_plan("Name")


def _value_plan(f, values):
    if f.id_suffix and not looks_like_proper_names(values):
        return _keep_plan()
    if f.text:
        return _scan_plan()
    if f.keep:
        if looks_like_proper_names(values):
            return _token_plan("Name")
        return _keep_plan()
    if looks_short_numeric(values):
        return _keep_plan()
    if f.safe_word:
        return _scan_plan()
    if looks_name_like(values):
        return _token_plan("Name")
    return _scan_plan()


def classify_column(name, col_type, values, tables):
    """Returns {action: keep | token | scan | redact, kind} for one column."""
    f = _name_flags(name)
    t = _text(col_type or "").lower()
    numeric = t in ("integer", "float")
    if f.dob:
        return _token_plan("Value")
    if t == "boolean":
        return _keep_plan()
    if t in ("date", "datetime"):
        return _keep_plan()
    plan = _identity_plan(f, numeric, values)
    if plan:
        return plan
    if looks_structured(values):
        return _scan_plan()
    if f.safe_name:
        return _scan_plan()
    if not numeric and f.person:
        return _token_plan("Person")
    if not numeric and f.company:
        return _token_plan("Company")
    if f.n == "name":
        return _name_plan(frozenset(tables))
    if numeric and not f.id_suffix and not f.keep and looks_like_phones(values):
        return _token_plan("Phone")
    if numeric:
        return _keep_plan()
    return _value_plan(f, values)


def apply_cell(state, plan, v):
    if v is None or isinstance(v, bool) or v == "":
        return v  # true/false (a json column has no type on Redash 7) stay as they are
    replaced = _replace(state, plan, v)
    if replaced is not None:
        return replaced
    if plan["action"] == "scan":
        if not isinstance(v, six.string_types):
            return deep_scan(state, v, 0)
        out = state.cells.get(v)
        if out is None:
            out = state.cells[v] = deep_scan(state, v, 0)
        return out
    if isinstance(v, (dict, list)):  # JSON in a kept column (email_settings) still gets the key rules
        return deep_scan(state, v, 0)
    return light_scan(state, v) if isinstance(v, six.string_types) else v


# A name replaced in one column often appears again in free text (an event title that names
# the plant, a JSON note that names the company). Every replaced name, person, company or
# address is replaced by the same token in the scanned columns of the file, matched word by
# word (case and punctuation between words do not matter). Kept columns (status, codes) are
# left alone, and a one-word name ("Active") is not spread.
PROPAGATE_RE = re.compile(r"^(Company|Person|Name|Address)_")
WORD_RE = re.compile(r"[\w" + MARKS + r"]+", UNICODE)
# what may stand between two words of one name: "Sample Traders", "Pvt. Ltd.", "A & B", "Ltd (India)"
NAME_GAP_RE = re.compile(r"^[\s.,&'()/-]{1,4}$")


def _propagatable(tok, orig):
    words = orig.split()
    return (
        PROPAGATE_RE.match(tok)
        and 4 <= len(orig) <= 80
        and len(words) <= 8
        and not orig.isdigit()
        and (len(words) > 1 or (len(orig) >= 5 and not tok.startswith("Name_") and not orig.islower()))
    )


def _joined(v, spans, i, n):
    """Words i..i+n-1 of v are one name: only spaces and name punctuation between them."""
    return all(NAME_GAP_RE.match(v[spans[k][1] : spans[k + 1][0]]) for k in range(i, i + n - 1))


def _spread(v, names, starts):
    """v with every known name (as a word sequence) replaced by its token."""
    spans = [(m.start(), m.end(), m.group(0).lower()) for m in WORD_RE.finditer(v)]
    out, last, i = [], 0, 0
    while i < len(spans):
        for n in range(min(starts.get(spans[i][2], 0), len(spans) - i), 0, -1):
            tok = names.get(tuple(w for _, _, w in spans[i : i + n]))
            if tok and _joined(v, spans, i, n):
                out += [v[last : spans[i][0]], tok]
                last, i = spans[i + n - 1][1], i + n
                break
        else:
            i += 1
    return "".join(out) + v[last:] if out else v


def propagate(state, rows, text_cols):
    # Names are looked up as word sequences: each cell is read once, and only at a word that starts
    # a name are the next words looked up in a dict. The time grows with the size of the text, not
    # with the number of names, even when many names share their first word ("Shree ...", "M/s ...").
    names, starts = {}, {}  # (words of a name) -> token; first word -> most words of a name it starts
    for tok, orig in state.originals.items():
        words = tuple(WORD_RE.findall(orig.lower()))
        if words and _propagatable(tok, orig):
            names.setdefault(words, tok)
            starts[words[0]] = max(starts.get(words[0], 0), len(words))
    if not names or not text_cols:
        return rows

    done = {}  # the same text comes back in many rows

    def fix(v):
        if not isinstance(v, six.string_types) or len(v) < 4:
            return v
        out = done.get(v)
        if out is None:
            out = done[v] = _spread(v, names, starts)
        return out

    cols = set(text_cols)
    return [[fix(v) if j in cols else v for j, v in enumerate(r)] for r in rows]


def anonymize(rows, plans, state=None):
    """rows: lists aligned with the plans (one per column). Returns (rows, state)."""
    state = state or State()
    # company and person columns first: the same name in a `name` column or in text then reuses
    # Company_N / Person_N, whatever the column order
    order = sorted(range(len(plans)), key=lambda j: plans[j]["kind"] not in ("Company", "Person"))
    out = [list(r) for r in rows]
    for j in order:
        for r_out, r in zip(out, rows):
            r_out[j] = apply_cell(state, plans[j], r[j])
    text_cols = [j for j, p in enumerate(plans) if p["action"] == "scan"]
    return propagate(state, out, text_cols), state


def plan_all(columns, rows, sql):
    tables = extract_tables(sql)
    return [classify_column(c["name"], c.get("type"), [r[j] for r in rows], tables) for j, c in enumerate(columns)]


def anonymize_query_data(query_data, sql):
    """Redash query result data ({columns, rows as dicts}) with identity data replaced."""
    columns = query_data.get("columns") or []
    names = [c["name"] for c in columns]
    rows = [[row.get(n) for n in names] for row in query_data.get("rows") or []]
    out, _ = anonymize(rows, plan_all(columns, rows, sql))
    return {"columns": columns, "rows": [dict(zip(names, r)) for r in out]}
