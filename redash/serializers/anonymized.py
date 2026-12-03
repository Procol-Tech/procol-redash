"""
"Download as Anonymized CSV File": the query result as a CSV with identity data replaced by tokens
(Company_1, Person_1, Email_1, PAN_1 ...) and secrets removed, so it can be shared outside Redash
(Slack, tickets, AI tools) without leaking customer data.

Rules come from procol-backend's schema and migrations. When unsure, text is scanned or replaced,
never kept: a wrong token costs a re-run, a wrong keep leaks.
"""
import json

import regex

from redash.serializers.query_result import serialize_data_to_dsv

IGNORE = regex.IGNORECASE
ASCII = regex.ASCII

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
    (regex.compile(r"^(gstin|gst_in)(_?(id|no|num|number))?$|^gst_?(id|no|num|number)$", IGNORE), "GSTIN"),
    (regex.compile(r"^pan_?(id|no|num|number|card)?$", IGNORE), "PAN"),
    (regex.compile(r"^(aadh?aa?r|uid)_?(id|no|num|number|card)?$", IGNORE), "Aadhaar"),
    (
        regex.compile(
            r"^(upi|vpa)_?(id|address)?$|^(passport|uan|driving_licen[cs]e|dl|voter)_?(id|no|num|number|code)?$"
            r"|^(cheque|check|utr)_?(no|num|number)$|^reference_number$|^(tax|vat|trn)_?(no|num|number|id)$",
            IGNORE,
        ),
        "Value",
    ),
    (regex.compile(r"^(cell|landline|alternate_?phone|alt_?mobile)_?(no|num|number)?$", IGNORE), "Phone"),
    (
        regex.compile(
            r"^(vehicle|truck|lorry|veh|gaadi)_?(no|num|number|reg_?no|registration_?(no|number)?)?$"
            r"|_(vehicle|truck)_?(no|number)$",
            IGNORE,
        ),
        "Vehicle",
    ),
    # Registration and licence numbers on vendor certificates: Udyam (MSME), FSSAI, IEC, CIN, TAN, LDC,
    # trade / drug / factory licences. `certificate_id` (a foreign key) does not match.
    (
        regex.compile(
            r"^(udyam|udyog_?aadhaa?r|msme|fssai|iec|cin|llpin|tan|ldc)"
            r"(_?(id|no|num|number|code|reg_?no|registration_?(no|number)?|certificate_?(no|number)?"
            r"|licen[cs]e_?(no|number)?))?$"
            r"|^((trade|drug|factory|shop|pollution|labou?r|gmp|iso|import|export)_)?"
            r"(certificate|cert|licen[cs]e|registration|reg)_?(no|num|number|code)$|^licen[cs]e_?id$",
            IGNORE,
        ),
        "Certificate",
    ),
    (regex.compile(r"^(device_?id|imei|fcm_?token|device_token)$", IGNORE), "Value"),
]

# The name of an uploaded file ("GST Certificate - <company>.pdf") often holds the company's name.
FILE_NAME_RE = regex.compile(
    r"^(file_?name|original_?file_?name|attachment_?name|document_?name|file_?label|blob_?name)$", IGNORE
)

# (regex on the column name, kind). Checked in order, first match wins.
SENSITIVE_COLUMNS = [
    (regex.compile(r"(^|_)e_?mails?($|_)|email_extension|^to$|^from$|^recipient$", IGNORE), "Email"),
    (regex.compile(r"phone|mobile|(^|_)mob($|_)|whatsapp|contact_?(no|number)|(^|_)tel($|_)", IGNORE), "Phone"),
    (regex.compile(r"gstin|gst_?(no|num|number)|gst_in", IGNORE), "GSTIN"),
    (regex.compile(r"(^|_)pan(_?no|_?num|_?number)?$", IGNORE), "PAN"),
    (regex.compile(r"aadh?aa?r", IGNORE), "Aadhaar"),
    (regex.compile(r"ifsc", IGNORE), "IFSC"),
    (
        regex.compile(
            r"account_?(no|num|number)|(^|_)account$|bank_?(ac|account|name|details)|(^|_)acc_?no|iban", IGNORE
        ),
        "Account",
    ),
    (regex.compile(r"(^|_)ip($|_)|ip_address|ip_used|ip_info", IGNORE), "IP"),
    (
        regex.compile(
            r"address|street|pin_?code|zip_?code|(^|_)zip($|_)|landmark|coordinates|latitude|longitude", IGNORE
        ),
        "Address",
    ),
    (regex.compile(r"^(domain|website)$|_domain$|_website$", IGNORE), "Value"),
    (
        regex.compile(
            r"password|passwd|(^|_)token($|_|s$)|tokens$|secret|(^|_)otp($|_)|api_?key|app_?key|app_?secret"
            r"|session_?id|cookie|signature|verification_code|device_id|push_tokens?",
            IGNORE,
        ),
        "Secret",
    ),
]

# Credentials whose names end like a config key or an id (app_key, api_key, a text session_id):
# removed even though NOT_IDENTITY_RE would keep `_key` and `_id` columns. A numeric session_id
# is a foreign key and stays.
CREDENTIAL_RE = regex.compile(
    r"^(api|app|secret|private|access|client|encryption|signing|master)_?key$"
    r"|_(api|app|secret|private|access|encryption|signing)_?key$|^session_?(id|key)$",
    IGNORE,
)

# Identity-looking names that are flags, counts, ids or config (users.is_phone_verified,
# countries.phone_prefix, sessions.token_type, email_template_id, otp_attempts ...).
NOT_IDENTITY_RE = regex.compile(
    r"^(is|has|should|can|send|allow)_|_(verified|sent|length|prefix|count|enabled|allowed|id|ids|type|types|status"
    r"|version|attempts|at|on|date|template|flag|mode|limit|config|key|setting|settings)$|^(total|login)_",
    IGNORE,
)
SAFE_NAME_RE = regex.compile(
    r"^(product|commodity|category|template|unit|uom|item|material|service|plant|module|form|widget|field|attribute"
    r"|tag|zone|city|state|country|currency|status|event|stage|step|workflow|quality|lot|section|column|tab|report"
    r"|approval|condition|permission|role|resource|class|job|queue|worker|table|key|file|document|attachment|sheet"
    r"|location|warehouse|department|division|cost_center|wbs|line|visualization|chart|machinery|certificate"
    r"|selling_city|buying_city|buying_zone|buying_location|selling_location|family|source|channel|bucket|model"
    r"|variant|grade|specification|spec)_?names?$",
    IGNORE,
)
PERSON_RE = regex.compile(
    r"^(first|last|middle|full|given|family|display)_?name$|^user_?name$|^username$"
    r"|^(user|person|contact|owner|creator|approver|requester|requestor|assignee|evaluator|employee|member|sender"
    r"|receiver|recipient|author|reviewer|signatory|poc|spoc|whodunnit)(_?name)?$"
    r"|^(created|updated|approved|assigned|requested|submitted|modified|reviewed)_by(_name)?$"
    r"|_(user|person|owner|approver|requester|evaluator|creator)_?name$",
    IGNORE,
)
COMPANY_RE = regex.compile(
    r"^(company|vendor|buyer|bidder|supplier|seller|firm|client|customer|organi[sz]ation|org|broker|transporter"
    r"|manufacturer|dealer|party|legal_entity|participant|beneficiary|payee)(_?name)?$"
    r"|_(company|vendor|buyer|bidder|supplier|seller|firm|client|customer|broker)_?name$"
    r"|^(company|vendor|buyer|supplier|seller|firm|client)_(display|legal|trade|short)_?name$",
    IGNORE,
)
# Free text: scanned. Checked before KEEP_RE so `price_comment` or `stage_remarks` are not kept.
TEXT_SCAN_RE = regex.compile(
    r"remark|description|message|comment|note|reason|body|detail|text|title|subject|error|log|payload|params|data"
    r"|json|response|request|header|summary|content|query|url|path|host|object|misc|info|meta|extra|context|answer"
    r"|value|changes|attributes|options|properties|config",
    IGNORE,
)
KEEP_RE = regex.compile(
    r"^(id|ids|ref|ref_?id|uuid|no|code|number|status|date|time|type|kind|state|role|level|stage|step|priority|mode"
    r"|method|action|event|year|month|week|day|hour|index|idx|lot|round|line|line_?item|currency|uom|unit|gst|rank"
    r"|score|version|sequence|position|count|qty|quantity|amount|price|rate|total|percent|percentage|duration|bytes"
    r"|size|response_code|vendor_code|erp_code|sap_code|item_code|plant_code)$"
    r"|(_id|_ids|_ref|_uuid|_no|_code|_number|_status|_at|_on|_date|_time|_type|_kind|_level|_mode|_count|_qty"
    r"|_quantity|_amount|_price|_rate|_total|_percent|_percentage|_gst|_rank|_score|_version|_sequence|_position"
    r"|_duration|_ms|_sec|_secs|_seconds|_bytes|_size|_length|_uom|_currency|_flag|_verified|_enabled)$"
    r"|^(is|has|can|should)_",
    IGNORE,
)
ID_SUFFIX_RE = regex.compile(
    r"(_id|_ids|_uuid|_ref|_at|_on|_date|_type|_status|_code|_no|_number|_count|_version|_kind|_mode)$", IGNORE
)

PREFIXES = frozenset(
    [
        "Company",
        "Person",
        "Name",
        "Email",
        "Phone",
        "GSTIN",
        "PAN",
        "Aadhaar",
        "IFSC",
        "Account",
        "Address",
        "IP",
        "Value",
        "Certificate",
        "File",
        "Vehicle",
    ]
)

REMOVED = "[removed]"


def _text(v):
    """Text of a cell as JSON writes it (true, 3 rather than True, 3.0), so equal values compare equal."""
    if v is None:
        return ""
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, float) and v.is_integer():
        return str(int(v))
    if isinstance(v, (dict, list)):
        return _json(v)
    return str(v)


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
class State:
    """Tokens of one file: the same value gets the same token everywhere in it."""

    def __init__(self):
        self.maps = {}
        self.counters = {}
        self.originals = {}  # placeholder -> original value, for the spread to free text

    def token(self, kind, raw):
        prefix = kind if kind in PREFIXES else "Value"
        if prefix == "File":
            return self.file_token(raw)
        original = _text(raw).strip()
        compact = regex.sub(r"[\s/().-]", "", original)
        digits = _digits(original)
        if prefix == "Phone" and compact.lstrip("+").isdigit() and len(digits) >= 10:
            # +91 90000 00000, 09000000000 and 9000000000 are one phone
            indian = len(digits) == 10 or digits[:-10] in ("0", "91", "091")
            original = digits[-10:] if indian and digits[-10] in "6789" else compact
        elif prefix in ("Vehicle", "Aadhaar"):
            original = compact.upper()
        if prefix == "Value":
            # tax_no, vat_no ... hold a GSTIN or a PAN more often than not: say which
            prefix = "GSTIN" if GSTIN_RE.fullmatch(original) else "PAN" if PAN_RE.fullmatch(original) else prefix
        norm = regex.sub(r"\s+", " ", original).lower()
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
URL_SECRET_RE = regex.compile(
    r"([?&](?:X-Amz-Signature|X-Amz-Credential|X-Amz-Security-Token|signature|sig|token|access_token|api_key|apikey"
    r"|key|otp|password)=)[^&\s\"'<>]+",
    IGNORE | ASCII,
)
JSON_SECRET_RE = regex.compile(
    r"([\"']?(?:password|passwd|access_token|refresh_token|auth_token|token|secret|api_key|apikey|app_secret|app_key"
    r"|otp|verification_code|push_token|cookie|authorization)[\"']?\s*(?:=>|:|=)\s*)(\"[^\"]*\"|'[^']*'|[^\s,;}&]+)",
    IGNORE | ASCII,
)
BEARER_RE = regex.compile(r"\b(Bearer|Basic|Token)\s+[A-Za-z0-9._~+/=-]{8,}", ASCII)
# A file kept inside a cell as base64 (an uploaded report stored as an encoded xlsx):
# decoded, it is the raw file with every name and number in it, so it is removed, not scanned.
ENCODED_RE = regex.compile(r"[A-Za-z0-9+/]{200,}={0,2}", ASCII)
# Links to uploaded files (certificates, invoices, photos): the path names the company and, signed,
# the link opens the file.
FILE_TYPES = r"pdf|jpe?g|png|gif|webp|heic|tiff?|xlsx?|xlsm|csv|docx?|pptx?|zip|rar|7z|msg|eml|txt"
STORAGE_HOST = (
    r"https?://[^\s\"'<>]*(?:amazonaws\.com|storage\.googleapis\.com|blob\.core\.windows\.net|cloudfront\.net)/"
)
QUERY_STRING = r"(?:\?[^\s\"'<>]*)?"
FILE_EXT_RE = regex.compile(r"\.(" + FILE_TYPES + r")$", IGNORE)
FILE_URL_RE = regex.compile(
    # a storage link whose path holds spaces ("GST Certificate - <company>.pdf"), up to its file type
    STORAGE_HOST + r"[^\"'<>\n,]{0,120}?\.(?:" + FILE_TYPES + r")" + QUERY_STRING + r"(?![\w.])"
    # any other storage link
    + r"|" + STORAGE_HOST + r"[^\s\"'<>]*"
    # a link to a file anywhere else
    + r"|https?://[^\s\"'<>?]+\.(?:" + FILE_TYPES + r")" + QUERY_STRING,
    IGNORE | ASCII,
)
# Indian number plates (MH12AB1234, MH 12 A 1234, KA-01-AB-1234, 22BH1234AA). Only real state codes,
# so product codes such as MS40NB1234 are left alone.
VEHICLE_RE = regex.compile(
    r"\b(?:AN|AP|AR|AS|BR|CG|CH|DD|DL|DN|GA|GJ|HP|HR|JH|JK|KA|KL|LA|LD|MH|ML|MN|MP|MZ|NL|OD|OR|PB|PY|RJ|SK|TN|TR|TS"
    r"|UK|UP|WB)[ /-]?\d{1,2}[ /-]?[A-Z]{1,3}[ /-]?\d{4}\b|\b\d{2}[ -]?BH[ -]?\d{4}[ -]?[A-Z]{1,2}\b",
    ASCII,
)
UDYAM_RE = regex.compile(r"\bUDYAM-[A-Z]{2}-\d{2}-\d{7}\b", IGNORE | ASCII)
UDYOG_AADHAAR_RE = regex.compile(r"\b[A-Z]{2}\d{2}[A-Z]\d{7}\b", ASCII)
CIN_RE = regex.compile(r"\b[LU]\d{5}[A-Z]{2}\d{4}[A-Z]{3}\d{6}\b", ASCII)
TAN_RE = regex.compile(r"\b[A-Z]{4}\d{5}[A-Z]\b", ASCII)
FSSAI_LABEL_RE = regex.compile(r"\b((?:fssai|licen[cs]e)[^0-9\n]{0,25})(\d{14})\b", IGNORE | ASCII)
JWT_RE = regex.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b", ASCII)
EMAIL_RE = regex.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+\b", ASCII)
GSTIN_RE = regex.compile(r"\b[0-3][0-9][A-Z]{5}[0-9]{4}[A-Z][0-9A-Z]Z[0-9A-Z]\b", ASCII)
PAN_RE = regex.compile(r"\b[A-Z]{3}[ABCFGHJLPTK][A-Z][0-9]{4}[A-Z]\b", ASCII)
IFSC_RE = regex.compile(r"\b[A-Z]{4}0[A-Z0-9]{6}\b", ASCII)
AADHAAR_RE = regex.compile(r"\b[2-9][0-9]{3}[ -][0-9]{4}[ -][0-9]{4}\b", ASCII)
AADHAAR_LABEL_RE = regex.compile(r"\b((?:aadh?aa?r|uid)[^0-9\n]{0,20})([2-9][0-9]{11})\b", IGNORE | ASCII)
ACCOUNT_RE = regex.compile(
    r"\b(a/c|acc(?:ount)?\.?\s*(?:no|number|num)?\.?|account_number|acc_no)([\"']?\s*[:#=-]?\s*[\"']?)(\d{9,18})\b",
    IGNORE | ASCII,
)
IN_PHONE_RE = regex.compile(r"(?<![\w+])(?:\+91[\s-]?|0)?[6-9]\d{4}[\s-]?\d{5}(?!\d)", ASCII)
INTL_PHONE_RE = regex.compile(r"(?<![\w+])\+(?!91)\d{1,3}[\s.-]?(?:\(?\d{1,5}\)?[\s.-]?){2,5}\d{2,5}\b", ASCII)
IPV4_RE = regex.compile(r"\b(?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3}\b", ASCII)
SECRET_SCHEME_RE = regex.compile(r"^(Bearer|Basic|Token)$")


def _digits(s):
    return regex.sub(r"\D", "", s)


def _json_secret(m):
    label, v = m.group(1), m.group(2)
    if SECRET_SCHEME_RE.match(v):
        return m.group(0)
    return label + (v[0] + REMOVED + v[0] if v[0] in "\"'" else REMOVED)


def scan_text(state, text):
    if text is None or text == "":
        return text
    s = _text(text)
    s = ENCODED_RE.sub(REMOVED, s)
    s = FILE_URL_RE.sub(lambda m: state.file_token(m.group(0)), s)
    s = URL_SECRET_RE.sub(lambda m: m.group(1) + REMOVED, s)
    s = BEARER_RE.sub(lambda m: m.group(1) + " " + REMOVED, s)
    s = JSON_SECRET_RE.sub(_json_secret, s)
    s = JWT_RE.sub(REMOVED, s)
    s = EMAIL_RE.sub(lambda m: state.token("Email", m.group(0)), s)
    s = GSTIN_RE.sub(lambda m: state.token("GSTIN", m.group(0)), s)
    s = _certificates(state, s)
    s = UDYOG_AADHAAR_RE.sub(lambda m: state.token("Certificate", m.group(0)), s)
    s = FSSAI_LABEL_RE.sub(lambda m: m.group(1) + state.token("Certificate", m.group(2)), s)
    s = PAN_RE.sub(lambda m: state.token("PAN", m.group(0)), s)
    s = IFSC_RE.sub(lambda m: state.token("IFSC", m.group(0)), s)
    s = AADHAAR_RE.sub(lambda m: _aadhaar(state, m.group(0)), s)
    s = AADHAAR_LABEL_RE.sub(
        lambda m: m.group(1) + state.token("Aadhaar", m.group(2)) if verhoeff_valid(m.group(2)) else m.group(0), s
    )
    s = ACCOUNT_RE.sub(lambda m: m.group(1) + m.group(2) + state.token("Account", m.group(3)), s)
    s = IN_PHONE_RE.sub(lambda m: state.token("Phone", _digits(m.group(0))[-10:]), s)
    s = INTL_PHONE_RE.sub(
        lambda m: state.token("Phone", regex.sub(r"[\s.()-]", "", m.group(0)))
        if len(_digits(m.group(0))) >= 10
        else m.group(0),
        s,
    )
    s = IPV4_RE.sub(lambda m: state.token("IP", m.group(0)), s)
    return s


def _certificates(state, s):
    for pattern in (UDYAM_RE, CIN_RE, TAN_RE):
        s = pattern.sub(lambda m: state.token("Certificate", m.group(0)), s)
    return VEHICLE_RE.sub(lambda m: state.token("Vehicle", regex.sub(r"[ /-]", "", m.group(0))), s)


def _aadhaar(state, m):
    return state.token("Aadhaar", _digits(m)) if verhoeff_valid(_digits(m)) else m


def light_scan(state, text):
    """
    Kept text (ids, codes, statuses) can still carry an identity value now and then: a GSTIN
    typed into vendor_code, an email in a reference. Only strong formats are replaced here, so
    codes and numeric ids stay as they are.
    """
    if not isinstance(text, str) or text == "":
        return text
    s = ENCODED_RE.sub(REMOVED, text)
    s = FILE_URL_RE.sub(lambda m: state.file_token(m.group(0)), s)
    s = URL_SECRET_RE.sub(lambda m: m.group(1) + REMOVED, s)
    s = JWT_RE.sub(REMOVED, s)
    s = EMAIL_RE.sub(lambda m: state.token("Email", m.group(0)), s)
    s = GSTIN_RE.sub(lambda m: state.token("GSTIN", m.group(0)), s)
    for pattern in (UDYAM_RE, CIN_RE):
        s = pattern.sub(lambda m: state.token("Certificate", m.group(0)), s)
    s = PAN_RE.sub(lambda m: state.token("PAN", m.group(0)), s)
    s = AADHAAR_RE.sub(lambda m: _aadhaar(state, m.group(0)), s)
    return s


# Keys inside JSON / YAML / Ruby-hash text follow the same rules as column names: an "email"
# or "pan_no" key is replaced, a "name" key only inside an object that is about a person or
# company (it has contact or identity siblings), so product and field names stay.
IDENTITY_SIBLING_RE = regex.compile(
    r"^(e_?mail|phone|mobile|contact.*|pan(_no)?|gst(in|_no)?|address.*|designation|first_name|last_name|company_id"
    r"|user_id|vendor_id|aadh?aa?r.*|ifsc.*|account_?(no|number)|bank_?name|city|pincode|owner_name)$",
    IGNORE,
)
IDENTITY_TEXT_RE = regex.compile(
    r"\b(e_?mail|phone|mobile|pan_no|gst_no|gstin|address|first_name|last_name|contact_person|designation|ifsc"
    r"|account_number)\b",
    IGNORE,
)
TOKEN_NUMBER_KINDS = frozenset(["Phone", "Aadhaar", "Account", "Value", "Certificate"])
# An uploaded file in JSON: {"label": "GST Certificate - <company>.pdf", "url": "https://...s3..."}
FILE_LINK_KEYS = frozenset(["url", "public_url", "file_url", "download_url", "signed_url"])
FILE_LABEL_KEYS = frozenset(["label", "name", "title", "file_name", "filename", "original_filename"])
# A bare 14-digit value in a form answer, or a bare 14-digit string under a key that says nothing
# (a row of a table answer), is a licence number (FSSAI): the question's label is in the form.
# Under an id-like key (order_no, *_id) it stays.
FORM_ANSWER_KEYS = frozenset(["value", "display_value", "answer", "response"])
LICENCE_NUMBER_RE = regex.compile(r"^\d{14}$", ASCII)


def _is_number(v):
    return isinstance(v, (int, float)) and not isinstance(v, bool)


def key_plan(key, value, identity):
    k = str(key)
    if k.lower() == "name":
        return _token_plan("Name", "name") if identity else _scan_plan("name")
    p = classify_column(k, "integer" if _is_number(value) else "string", [value], frozenset())
    if p["kind"] == "Name" and not identity:
        return _scan_plan("name-like")
    return p


def anon_value(state, key, v, identity, depth):
    if v is None or depth > 40:
        return v
    if isinstance(v, list):
        return [anon_value(state, key, x, identity, depth + 1) for x in v]
    if isinstance(v, dict):
        return anon_object(state, v, depth + 1)
    p = key_plan(key, v, identity)
    answer = str(key).lower() in FORM_ANSWER_KEYS or (isinstance(v, str) and p["action"] == "scan")
    if p["action"] not in ("token", "redact") and answer and not isinstance(v, bool):
        if LICENCE_NUMBER_RE.match(_text(v).strip()):
            return state.token("Certificate", v)
    if isinstance(v, (bool, int, float)):
        if p["action"] == "token" and p["kind"] in TOKEN_NUMBER_KINDS:
            return state.token(p["kind"], v)
        return v
    if p["action"] == "token":
        return state.token(p["kind"] or "Value", v)
    if p["action"] == "redact":
        return REMOVED
    if p["action"] == "keep":
        return light_scan(state, v)
    return deep_scan(state, v, depth + 1)


def anon_object(state, obj, depth):
    identity = any(IDENTITY_SIBLING_RE.match(str(k)) for k in obj)
    link = next(
        (
            v
            for k, v in obj.items()
            if str(k).lower() in FILE_LINK_KEYS and isinstance(v, str) and FILE_URL_RE.search(v)
        ),
        None,
    )
    out = {}
    for k, v in obj.items():
        if link and str(k).lower() in FILE_LABEL_KEYS and isinstance(v, str) and v:
            out[k] = state.file_token(link, v)
        else:
            out[k] = anon_value(state, k, v, identity, depth)
    return out


# 'key': 'value' | "key" => "value" | key: value (YAML line). Values of identity keys are
# replaced; the rest is left to scan_text.
KV_QUOTED_RE = regex.compile(r"([\"']?)([A-Za-z_][\w]*)\1(\s*(?::|=>|=)\s*)u?([\"'])((?:\\.|(?!\4).)*)\4", ASCII)
KV_YAML_RE = regex.compile(r"^(\s*-?\s*)([A-Za-z_][\w]*)(:[ \t]+)(?![\"'{\[|>-])([^\n]+)$", regex.M | ASCII)


def kv_text(state, text):
    identity = bool(IDENTITY_TEXT_RE.search(text))

    def sub(key, val):
        p = key_plan(key, val, identity)
        if p["action"] == "token":
            return state.token(p["kind"] or "Value", val)
        if p["action"] == "redact":
            return REMOVED
        return None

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
            parsed = json.loads(t)
        except ValueError:
            parsed = None  # not JSON: Ruby hash or text
        if isinstance(parsed, (dict, list)):
            return scan_text(state, deep_scan(state, parsed, depth))
    return scan_text(state, kv_text(state, s))


# ── SQL tables (for the ambiguous `name` column) ─────────────────────────────
NOT_TABLES = frozenset(
    ["lateral", "unnest", "select", "generate_series", "jsonb_array_elements", "json_array_elements"]
)
FROM_RE = regex.compile(
    r"\bfrom\s+([\s\S]*?)(?=\bwhere\b|\b(?:inner|left|right|full|cross)?\s*join\b|\bgroup\s+by\b|\border\s+by\b"
    r"|\blimit\b|\bunion\b|\bhaving\b|\bwindow\b|\)|;|\Z)",
    IGNORE,
)
JOIN_RE = regex.compile(r"\bjoin\s+(?!\()(?:lateral\s+)?(\"?[a-zA-Z_][\w.]*\"?)", IGNORE)
TABLE_RE = regex.compile(r"^[a-z_][\w]*$")


def strip_sql_comments(sql):
    return regex.sub(r"/\*[\s\S]*?\*/", " ", regex.sub(r"--[^\n]*", " ", sql or ""))


def extract_tables(sql):
    out = set()
    clean = strip_sql_comments(sql)

    def add(raw):
        words = regex.sub(r"^only\s+", "", raw.strip(), flags=IGNORE).split()
        if not words:
            return
        t = words[0].replace('"', "").split(".")[-1].lower()
        if TABLE_RE.match(t) and t not in NOT_TABLES:
            out.add(t)

    for m in FROM_RE.finditer(clean):
        if not regex.match(r"\s*\(", m.group(1)):
            for part in m.group(1).split(","):
                add(part)
    for m in JOIN_RE.finditer(clean):
        add(m.group(1))
    return out


# ── column classification ────────────────────────────────────────────────────
NAME_LIKE_RE = regex.compile(r"^\p{L}[\p{L}\p{M}.&'()/,\- ]{1,79}$")
SHORT_NUMBER_RE = regex.compile(r"^-?[\d,]*\.?\d+(e[+-]?\d+)?$", IGNORE | ASCII)
STRUCTURED_RE = regex.compile(r"^\s*[{\[]|^---\s")


def _non_empty(values):
    return [v for v in values if v is not None and _text(v).strip() != ""][:200]


def _share(values, test):
    sample = _non_empty(values)
    return bool(sample) and sum(1 for v in sample if test(_text(v).strip())) / len(sample) >= 0.6


def looks_name_like(values):
    return _share(values, lambda s: bool(NAME_LIKE_RE.match(s)) and len(s.split()) <= 8)


def looks_like_proper_names(values):
    """Names like "Test User": several words, starting with a capital. Status words ("active") are not."""
    return _share(values, lambda s: bool(NAME_LIKE_RE.match(s)) and s[0].isupper() and regex.search(r"\s", s))


def looks_structured(values):
    return any(isinstance(v, (dict, list)) or STRUCTURED_RE.search(_text(v)) for v in _non_empty(values)[:50])


def looks_short_numeric(values):
    """Short numbers or decimals. Long digit runs (phones, Aadhaar, accounts) are not."""
    sample = [_text(v).strip() for v in _non_empty(values)]
    return bool(sample) and all(SHORT_NUMBER_RE.match(s) and ("." in s or len(_digits(s)) <= 8) for s in sample)


# A column plan: {"action": keep | token | scan | redact, "kind": placeholder prefix, "reason": why}.
def _token_plan(kind, reason):
    return {"action": "token", "kind": kind, "reason": reason}


def _keep_plan(reason):
    return {"action": "keep", "kind": None, "reason": reason}


def _scan_plan(reason):
    return {"action": "scan", "kind": None, "reason": reason}


def _redact_plan(reason):
    return {"action": "redact", "kind": "Secret", "reason": reason}


def _identity_plan(n, numeric):
    if not numeric and CREDENTIAL_RE.search(n):
        return _redact_plan("credential")
    if not numeric and FILE_NAME_RE.search(n):
        return _token_plan("File", "file name")
    for pattern, kind in SENSITIVE_IDS:
        if pattern.search(n):
            return _token_plan(kind, "{} number".format(kind.lower()))
    for pattern, kind in SENSITIVE_COLUMNS:
        if not pattern.search(n):
            continue
        if NOT_IDENTITY_RE.search(n):
            return _keep_plan("flag / id / config about an identity field")
        if kind == "Secret":
            return _redact_plan("secret")
        return _token_plan(kind, "{} column".format(kind.lower()))
    return None


def _name_plan(tables):
    listed = ", ".join(sorted(tables))
    if tables and tables <= SAFE_NAME_TABLES:
        return _scan_plan("name from {}: scanned".format(listed))
    if tables and tables <= COMPANY_TABLES:
        return _token_plan("Company", "company name ({})".format(listed))
    if tables and tables <= PERSON_TABLES:
        return _token_plan("Person", "person name ({})".format(listed))
    return _token_plan("Name", "name (table unknown or not a product table)")


def _value_plan(n, values):
    if ID_SUFFIX_RE.search(n) and not looks_like_proper_names(values):
        return _keep_plan("id / status / code")
    if TEXT_SCAN_RE.search(n):
        return _scan_plan("free text: scanned")
    if KEEP_RE.search(n):
        if looks_like_proper_names(values):
            return _token_plan("Name", "id-like column but values look like names")
        return _keep_plan("id / status / number")
    if looks_short_numeric(values):
        return _keep_plan("number")
    if looks_name_like(values):
        return _token_plan("Name", "values look like names")
    return _scan_plan("text: scanned")


def classify_column(name, col_type, values, tables):
    """Returns {action: keep | token | scan | redact, kind, reason} for one column."""
    # Redash renames duplicate columns (name1, email1); `?column?` is an unnamed expression.
    n = regex.sub(r"(?<=[a-z_])\d+$", "", str(name or "").strip(), flags=IGNORE).lower()
    t = str(col_type or "").lower()
    numeric = t in ("integer", "float")
    if t == "boolean":
        return _keep_plan("true / false")
    if t in ("date", "datetime"):
        return _keep_plan("date")
    plan = _identity_plan(n, numeric)
    if plan:
        return plan
    if looks_structured(values):
        return _scan_plan("json / structured: identity keys and patterns replaced")
    if SAFE_NAME_RE.search(n):
        return _scan_plan("product / config name: scanned")
    if not numeric and PERSON_RE.search(n):
        return _token_plan("Person", "person")
    if not numeric and COMPANY_RE.search(n):
        return _token_plan("Company", "company")
    if n == "name":
        return _name_plan(frozenset(tables))
    if numeric:
        return _keep_plan("number")
    return _value_plan(n, values)


def apply_cell(state, plan, v):
    if v is None or v == "":
        return v
    action = plan["action"]
    if action == "keep":
        return light_scan(state, v) if isinstance(v, str) else (_json(v) if isinstance(v, (dict, list)) else v)
    if action == "token":
        return state.token(plan["kind"] or "Value", v)
    if action == "scan":
        return deep_scan(state, v, 0)
    if action == "redact":
        return REMOVED
    return v


# A name replaced in one column often appears again in free text (an event title that names
# the plant, a JSON note that names the company). Every replaced name, person, company or
# address is replaced by the same token wherever else it appears in the file.
PROPAGATE_RE = regex.compile(r"^(Company|Person|Name|Address)_")
LOWER_WORD_RE = regex.compile(r"^[a-z_]+$")


def _propagatable(tok, orig):
    return (
        PROPAGATE_RE.match(tok)
        and 4 <= len(orig) <= 80
        and len(orig.split()) <= 8
        and not orig.isdigit()
        and (regex.search(r"\s", orig) or len(orig) >= 5)
        and not LOWER_WORD_RE.match(orig)
    )


def propagate(state, rows, text_cols):
    pairs = sorted(
        [(tok, orig) for tok, orig in state.originals.items() if _propagatable(tok, orig)], key=lambda p: -len(p[1])
    )
    if not pairs or not text_cols:
        return rows
    by_lower = {orig.lower(): tok for tok, orig in pairs}
    patterns = []
    for i in range(0, len(pairs), 200):
        alt = "|".join(regex.sub(r"\s+", r"\\s+", regex.escape(o, literal_spaces=True)) for _, o in pairs[i : i + 200])
        try:
            patterns.append(regex.compile(r"(?<![\p{L}\p{N}])(?:" + alt + r")(?![\p{L}\p{N}])", IGNORE))
        except regex.error:
            pass  # a chunk that cannot compile is skipped; its names stay tokenized in their own column

    def replace(m):
        return by_lower.get(regex.sub(r"\s+", " ", m.group(0)).lower(), m.group(0))

    def fix(v):
        if not isinstance(v, str) or len(v) < 4:
            return v
        for p in patterns:
            v = p.sub(replace, v)
        return v

    cols = set(text_cols)
    return [[fix(v) if j in cols else v for j, v in enumerate(r)] for r in rows]


def anonymize(columns, rows, plans, state=None):
    """columns: [{name, type}], rows: lists aligned with columns, plans: one per column."""
    state = state or State()
    out = [[apply_cell(state, plans[j], v) for j, v in enumerate(r)] for r in rows]
    text_cols = [j for j, p in enumerate(plans) if p["action"] in ("scan", "keep")]
    return propagate(state, out, text_cols), state


def plan_all(columns, rows, sql):
    tables = extract_tables(sql)
    return [classify_column(c["name"], c.get("type"), [r[j] for r in rows], tables) for j, c in enumerate(columns)]


def anonymize_query_data(query_data, sql):
    """Redash query result data ({columns, rows as dicts}) with identity data replaced."""
    columns = query_data.get("columns") or []
    names = [c["name"] for c in columns]
    rows = [[row.get(n) for n in names] for row in query_data.get("rows") or []]
    out, _ = anonymize(columns, rows, plan_all(columns, rows, sql))
    return {"columns": columns, "rows": [dict(zip(names, r)) for r in out]}


def serialize_query_result_to_anonymized_dsv(query_result, delimiter):
    return serialize_data_to_dsv(anonymize_query_data(query_result.data, query_result.query_text), delimiter)
