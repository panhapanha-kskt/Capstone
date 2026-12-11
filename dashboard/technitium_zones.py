"""Technitium DNS zone management for the DNS Test Lab (stdlib only).

A customer workspace can host its own domain as a Primary Zone on the SOC's
Technitium server. The new zone copies the records of a template zone
(default cadt.edu.kh) with the template domain rewritten to the customer's
domain, so the customer's domain is simulated the same way.

The Technitium API token stays on the SOC side: TECHNITIUM_API_KEY from the
environment, else from the project's .env file.
"""
import http.client
import ipaddress
import json
import os
import re
import threading
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from urllib.parse import urlencode, urlparse

ROOT = Path(__file__).resolve().parent.parent
API_TIMEOUT_S = 8
COPY_WORKERS = 8  # template records are copied to a new zone in parallel
DEFAULT_API_URL = "http://127.0.0.1:5380"
DEFAULT_TEMPLATE_ZONE = "cadt.edu.kh"

# Every record type a customer can simulate, the same list as Technitium's "Add Record"
# dialog (minus DNSSEC/app-only types). Each field is
#   (API parameter for add/delete, key in records/get rData, label, kind)
# kind: ipv4 | ipv6 | host | text | text? (optional) | hex | uri | svcparams |
#       int:LOW:HIGH | choice:A,B,C
RECORD_SPECS = {
    "A": [("ipAddress", "ipAddress", "IPv4 address", "ipv4")],
    "AAAA": [("ipAddress", "ipAddress", "IPv6 address", "ipv6")],
    "CNAME": [("cname", "cname", "Alias target", "host")],
    "ANAME": [("aname", "aname", "Target host", "host")],
    "DNAME": [("dname", "dname", "Target domain", "host")],
    "NS": [("nameServer", "nameServer", "Name server", "host")],
    "PTR": [("ptrName", "ptrName", "Host name", "host")],
    "MX": [("preference", "preference", "Priority", "int:0:65535"),
           ("exchange", "exchange", "Mail server", "host")],
    "TXT": [("text", "text", "Text", "text")],
    "SRV": [("priority", "priority", "Priority", "int:0:65535"),
            ("weight", "weight", "Weight", "int:0:65535"),
            ("port", "port", "Port", "int:1:65535"),
            ("target", "target", "Target host", "host")],
    "CAA": [("flags", "flags", "Flags", "int:0:255"),
            ("tag", "tag", "Tag", "choice:issue,issuewild,iodef"),
            ("value", "value", "Value", "text")],
    "URI": [("uriPriority", "priority", "Priority", "int:0:65535"),
            ("uriWeight", "weight", "Weight", "int:0:65535"),
            ("uri", "uri", "URI", "uri")],
    "NAPTR": [("naptrOrder", "order", "Order", "int:0:65535"),
              ("naptrPreference", "preference", "Preference", "int:0:65535"),
              ("naptrFlags", "flags", "Flags", "choice:S,A,U,P,"),
              ("naptrServices", "services", "Services", "text"),
              ("naptrRegexp", "regexp", "Regexp", "text?"),
              ("naptrReplacement", "replacement", "Replacement", "host")],
    "SSHFP": [("sshfpAlgorithm", "algorithm", "Algorithm", "choice:RSA,DSA,ECDSA,Ed25519,Ed448"),
              ("sshfpFingerprintType", "fingerprintType", "Fingerprint type", "choice:SHA1,SHA256"),
              ("sshfpFingerprint", "fingerprint", "Fingerprint (hex)", "hex")],
    "TLSA": [("tlsaCertificateUsage", "certificateUsage", "Usage", "choice:PKIX-TA,PKIX-EE,DANE-TA,DANE-EE"),
             ("tlsaSelector", "selector", "Selector", "choice:Cert,SPKI"),
             ("tlsaMatchingType", "matchingType", "Matching type", "choice:Full,SHA2-256,SHA2-512"),
             ("tlsaCertificateAssociationData", "certificateAssociationData", "Data (hex)", "hex")],
    "SVCB": [("svcPriority", "svcPriority", "Priority", "int:0:65535"),
             ("svcTargetName", "svcTargetName", "Target", "host"),
             ("svcParams", "svcParams", "Params (key=value, …)", "svcparams")],
    "HTTPS": [("svcPriority", "svcPriority", "Priority", "int:0:65535"),
              ("svcTargetName", "svcTargetName", "Target", "host"),
              ("svcParams", "svcParams", "Params (key=value, …)", "svcparams")],
}
RECORD_PARAMS = {rtype: tuple(f[0] for f in spec) for rtype, spec in RECORD_SPECS.items()}
NAME_KINDS = {"host"}


def record_types():
    """The record types and their fields, for the website's form."""
    return {
        rtype: [{"param": param, "label": label, "kind": kind.split(":")[0],
                 **({"choices": kind.split(":", 1)[1].split(",")} if kind.startswith("choice:") else {}),
                 **({"min": int(kind.split(":")[1]), "max": int(kind.split(":")[2])}
                    if kind.startswith("int:") else {})}
                for param, _key, label, kind in spec]
        for rtype, spec in RECORD_SPECS.items()
    }


# Used when the template zone can't be read. 192.0.2.0/24 is a documentation range.
FALLBACK_RECORDS = [
    ("@", "A", 3600, {"ipAddress": "192.0.2.10"}),
    ("www", "CNAME", 3600, {"cname": "@"}),
    ("mail", "A", 3600, {"ipAddress": "192.0.2.20"}),
    ("@", "MX", 3600, {"preference": "10", "exchange": "mail"}),
    ("@", "TXT", 3600, {"text": "v=spf1 mx -all"}),
]

LABEL_RE = re.compile(r"^(?:\*|_?[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)$")
HOST_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")


class TechnitiumError(Exception):
    """A problem talking to Technitium. str() is safe to show to the customer."""

    def __init__(self, message, status=502):
        super().__init__(message)
        self.status = status


_dotenv_cache = {"key": None, "values": {}}


def _dotenv_value(name):
    """A value from the project's .env, re-read only when the file changes."""
    path = ROOT / ".env"
    try:
        stat = path.stat()
    except OSError:
        return ""
    key = (str(path), stat.st_mtime_ns, stat.st_size)
    if _dotenv_cache["key"] != key:
        values = {}
        try:
            for line in path.read_text(encoding="utf-8").splitlines():
                name_part, sep, value = line.strip().partition("=")
                if sep and not name_part.startswith("#"):
                    values[name_part.strip()] = value.strip().strip('"').strip("'")
        except OSError:
            return ""
        _dotenv_cache.update(key=key, values=values)
    return _dotenv_cache["values"].get(name, "")


def api_token():
    return os.environ.get("TECHNITIUM_API_KEY", "").strip() or _dotenv_value("TECHNITIUM_API_KEY")


def api_url():
    value = (os.environ.get("SOC_TECHNITIUM_API_URL", "").strip() or DEFAULT_API_URL).rstrip("/")
    parsed = urlparse(value)
    if parsed.scheme not in ("http", "https") or not parsed.hostname or parsed.path or parsed.query:
        raise TechnitiumError("SOC_TECHNITIUM_API_URL must look like http://127.0.0.1:5380.", 500)
    return value


def template_zone():
    return (os.environ.get("SOC_DNS_TEMPLATE_ZONE", "").strip().rstrip(".").lower()
            or DEFAULT_TEMPLATE_ZONE)


def is_configured():
    return bool(api_token())


_local = threading.local()


def _transport(url, body):
    """POST body to url over a kept-alive connection (one per thread). Returns (status, bytes)."""
    parsed = urlparse(url)
    origin = (parsed.scheme, parsed.hostname, parsed.port)
    path = parsed.path
    for attempt in (1, 2):
        connection = getattr(_local, "connection", None)
        if connection is None or getattr(_local, "origin", None) != origin:
            if connection is not None:
                connection.close()
            factory = http.client.HTTPSConnection if parsed.scheme == "https" else http.client.HTTPConnection
            connection = factory(parsed.hostname, parsed.port, timeout=API_TIMEOUT_S)
            _local.connection, _local.origin = connection, origin
        try:
            connection.request("POST", path, body=body, headers={
                "Content-Type": "application/x-www-form-urlencoded", "Connection": "keep-alive"})
            response = connection.getresponse()
            return response.status, response.read()
        except (http.client.HTTPException, ConnectionError) as exc:
            # A kept-alive connection the server already closed: reconnect once.
            connection.close()
            _local.connection = None
            if attempt == 2:
                raise OSError(str(exc)) from exc
        except OSError:
            connection.close()
            _local.connection = None
            raise
    raise OSError("unreachable")


def call(endpoint, params=None):
    """POST to the Technitium HTTP API; returns its "response" object."""
    token = api_token()
    if not token:
        raise TechnitiumError(
            "Technitium automation is not set up on the SOC yet. Create an API token in the "
            "Technitium console (Administration → Sessions → Create Token) and put it in the "
            "project's .env as TECHNITIUM_API_KEY, then restart the SOC.", 503)
    body = urlencode({**(params or {}), "token": token}).encode("ascii")
    try:
        status_code, raw = _transport(f"{api_url()}/api/{endpoint}", body)
    except OSError as exc:
        raise TechnitiumError(
            "The Technitium DNS server could not be reached. Check that its container is running.",
            503) from exc
    if status_code != 200:
        raise TechnitiumError(f"Technitium answered HTTP {status_code}.")
    try:
        payload = json.loads(raw.decode("utf-8"))
    except ValueError as exc:
        raise TechnitiumError("Technitium sent a reply that could not be read.") from exc
    status = payload.get("status")
    if status == "ok":
        return payload.get("response") or {}
    if status == "invalid-token":
        raise TechnitiumError(
            "Technitium rejected the SOC's API token. Create a new token and update "
            "TECHNITIUM_API_KEY in .env.", 503)
    raise TechnitiumError(f"Technitium: {payload.get('errorMessage') or 'request failed'}.")


# ── names and values ─────────────────────────────────────────────

def _rewrite(text, old, new):
    """Replace the template domain with the customer's domain wherever it appears as a name."""
    if not isinstance(text, str) or not old:
        return text
    return re.sub(rf"(?<![a-z0-9-]){re.escape(old)}(?=\.?$|[^a-z0-9-])", new, text, flags=re.IGNORECASE)


def _absolute(name, zone):
    """'@' → zone, 'www' → www.zone, a name already in the zone stays as is."""
    name = (name or "").strip().rstrip(".").lower()
    if name in ("", "@"):
        return zone
    if name == zone or name.endswith("." + zone):
        return name
    return f"{name}.{zone}"


# Second-level labels under a two-letter country TLD that are registries themselves
# (cadt.edu.kh, shop.com.kh, example.co.uk), so the zone keeps three labels.
SECOND_LEVEL = {"ac", "co", "com", "edu", "gov", "net", "org", "per", "mil"}


def zone_for(domain):
    """The domain a customer would register for a name: www.shop.com → shop.com,
    lms.cadt.edu.kh → cadt.edu.kh. Service labels (_dmarc …) are skipped."""
    labels = [label for label in domain.lower().rstrip(".").split(".") if label]
    while labels and labels[0].startswith("_"):
        labels = labels[1:]
    keep = 3 if (len(labels) >= 3 and len(labels[-1]) == 2 and labels[-2] in SECOND_LEVEL) else 2
    if len(labels) < keep:
        raise ValueError("Enter a full domain name such as mycompany.com.")
    return ".".join(labels[-keep:])


def record_name(name, zone):
    if not isinstance(name, str) or len(name) > 253:
        raise ValueError("Enter a record name such as @, www or _dmarc.")
    full = _absolute(name, zone)
    if len(full) > 253:
        raise ValueError("The record name is too long.")
    relative = full[: -len(zone)].rstrip(".")
    if relative and not all(LABEL_RE.fullmatch(label) for label in relative.split(".")):
        raise ValueError("Use letters, digits and hyphens in the record name (e.g. @, www, _dmarc).")
    if "*" in relative.split(".")[1:]:
        raise ValueError("A wildcard (*) may only be the first label.")
    return full


def _host_value(value, zone, field):
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"Enter the {field}.")
    host = _absolute(value, zone) if value.strip() in ("@",) else value.strip().rstrip(".").lower()
    if "." not in host or host.rsplit(".", 1)[-1].startswith("_"):
        host = f"{host}.{zone}"  # relative: www → www.zone, _sip._udp → _sip._udp.zone
    labels = host.split(".")
    if len(host) > 253 or not all(HOST_LABEL_RE.fullmatch(label) or LABEL_RE.fullmatch(label)
                                  for label in labels):
        raise ValueError(f"Enter a valid host name for the {field}.")
    return host


def _number(value, field, low, high):
    try:
        number = int(str(value).strip())
    except (TypeError, ValueError):
        raise ValueError(f"{field} must be a whole number.") from None
    if not low <= number <= high:
        raise ValueError(f"{field} must be from {low} to {high}.")
    return str(number)


LEGACY_VALUE_FIELD = {  # older form fields: "value" (+ priority/weight/port/tag)
    "A": "ipAddress", "AAAA": "ipAddress", "CNAME": "cname", "NS": "nameServer", "MX": "exchange",
    "TXT": "text", "SRV": "target", "CAA": "value",
}


def _legacy_fields(record_type, fields):
    """Accept {"value", "priority", …} from older clients as well as {param: value}."""
    out = dict(fields.get("fields") or {}) if isinstance(fields.get("fields"), dict) else {}
    if record_type in LEGACY_VALUE_FIELD and "value" in fields and LEGACY_VALUE_FIELD[record_type] not in out:
        out[LEGACY_VALUE_FIELD[record_type]] = fields.get("value")
        if record_type == "MX":
            out.setdefault("preference", fields.get("priority", 10))
        if record_type == "SRV":
            out.setdefault("priority", fields.get("priority", 10))
            out.setdefault("weight", fields.get("weight", 5))
            out.setdefault("port", fields.get("port"))
        if record_type == "CAA":
            out.setdefault("flags", fields.get("flags", 0))
            out.setdefault("tag", fields.get("tag") or "issue")
    return out


def _check(kind, value, label, zone):
    value = "" if value is None else str(value).strip()
    if kind == "ipv4" or kind == "ipv6":
        version = 4 if kind == "ipv4" else 6
        try:
            address = ipaddress.ip_address(value)
        except ValueError:
            raise ValueError(f"Enter an IPv{version} address.") from None
        if address.version != version:
            raise ValueError(f"Enter an IPv{version} address.")
        return str(address)
    if kind == "host":
        if value == ".":
            return value
        return _host_value(value, zone, label.lower())
    if kind.startswith("int:"):
        _, low, high = kind.split(":")
        return _number(value, label, int(low), int(high))
    if kind.startswith("choice:"):
        choices = kind.split(":", 1)[1].split(",")
        match = next((choice for choice in choices if choice.lower() == value.lower()), None)
        if match is None:
            raise ValueError(f"{label} must be one of: " + ", ".join(c or "(empty)" for c in choices) + ".")
        return match
    if kind == "hex":
        if not re.fullmatch(r"(?:[0-9a-fA-F]{2}){1,1024}", value):
            raise ValueError(f"{label} must be hexadecimal, e.g. a SHA-256 fingerprint.")
        return value.upper()
    if kind == "uri":
        parsed = urlparse(value)
        if not parsed.scheme or not (parsed.netloc or parsed.path) or len(value) > 2000:
            raise ValueError("Enter a URI such as https://www.example.com/.")
        return value
    if kind == "svcparams":
        if not value:
            return ""
        pairs = []
        for item in re.split(r"[\s,]+", value):
            key, sep, val = item.partition("=")
            if not sep or not re.fullmatch(r"[a-z0-9-]{1,32}", key.lower()) or not val:
                raise ValueError("Write params as key=value, e.g. alpn=h2 port=443.")
            pairs += [key.lower(), val]
        return "|".join(pairs)
    if kind in ("text", "text?"):
        if (not value and kind == "text") or len(value) > 2000 or any(ord(c) < 32 for c in value):
            raise ValueError(f"Enter the {label.lower()} (up to 2000 characters, one line).")
        return value
    raise ValueError(f"Unsupported field kind {kind}.")


def record_params(record_type, fields, zone):
    """Validate a customer's record data; returns the Technitium API parameters."""
    if record_type not in RECORD_SPECS:
        raise ValueError("Record type must be one of: " + ", ".join(RECORD_SPECS) + ".")
    values = _legacy_fields(record_type, fields)
    return {param: _check(kind, values.get(param), label, zone)
            for param, _key, label, kind in RECORD_SPECS[record_type]}


def ttl_value(value):
    if value in (None, ""):
        return "3600"
    return _number(value, "TTL", 60, 604800)


SOA_FIELDS = ("primaryNameServer", "responsiblePerson", "serial", "refresh", "retry", "expire", "minimum")


def _rdata_param(value):
    """An rData value as the string the add/delete API takes (svcParams dict → k|v|k|v)."""
    if isinstance(value, dict):
        return "|".join(f"{key}|{val}" for key, val in value.items())
    if isinstance(value, bool):
        return "true" if value else "false"
    return "" if value is None else str(value)


def rdata_params(record_type, rdata):
    """records/get rData → the add/delete API parameters, or None for unsupported types."""
    spec = RECORD_SPECS.get(record_type)
    if not spec or not isinstance(rdata, dict):
        return None
    return {param: _rdata_param(rdata.get(key)) for param, key, _label, _kind in spec}


def display_value(record_type, rdata):
    if record_type == "SOA" and isinstance(rdata, dict):
        return " ".join(str(rdata.get(field, "")) for field in SOA_FIELDS)
    spec = RECORD_SPECS.get(record_type)
    if not spec or not isinstance(rdata, dict):
        return json.dumps(rdata, sort_keys=True) if rdata else ""
    parts = []
    for _param, key, _label, kind in spec:
        value = rdata.get(key)
        if isinstance(value, dict):
            value = " ".join(f"{k}={v}" for k, v in value.items())
        value = "" if value is None else str(value)
        parts.append(f'"{value}"' if kind in ("text", "text?") else value)
    return " ".join(part for part in parts if part != "")


# ── server settings ──────────────────────────────────────────────

# Settings → Logging, as the SOC needs it: every query logged (file and console), local time,
# kept 365 days, plus in-memory stats. Re-applied automatically if someone changes them.
LOGGING_SETTINGS = {
    "enableLogging": True,
    "loggingType": "FileAndConsole",
    "ignoreResolverLogs": False,
    "logQueries": True,
    "useLocalTime": True,
    "logFolder": "logs",
    "maxLogFileDays": 365,
    "enableInMemoryStats": True,
    "maxStatFileDays": 365,
}


def ensure_logging_settings():
    """Apply LOGGING_SETTINGS where Technitium differs. Returns the names it changed."""
    current = call("settings/get")
    changed = {key: value for key, value in LOGGING_SETTINGS.items()
               if str(current.get(key)).lower() != str(value).lower()}
    if changed:
        call("settings/set", {key: (str(value).lower() if isinstance(value, bool) else str(value))
                              for key, value in changed.items()})
    return sorted(changed)


# ── zones ────────────────────────────────────────────────────────

def list_zone_names():
    response = call("zones/list")
    return {str(zone.get("name", "")).lower() for zone in response.get("zones", [])}


def zone_records(zone):
    response = call("zones/records/get", {"domain": zone, "zone": zone, "listZone": "true"})
    records = []
    for record in response.get("records", []):
        record_type = record.get("type")
        rdata = record.get("rData") or {}
        records.append({
            "name": record.get("name", zone),
            "type": record_type,
            "ttl": record.get("ttl"),
            "value": display_value(record_type, rdata),
            "rdata": rdata_params(record_type, rdata) or {},
            "editable": record_type in RECORD_SPECS and not record.get("disabled", False),
        })
    return records


def _template_records(template, zone):
    """Records of the template zone, rewritten to zone. None if the template can't be read."""
    try:
        response = call("zones/records/get",
                        {"domain": template, "zone": template, "listZone": "true"})
    except TechnitiumError:
        return None
    copied = []
    for record in response.get("records", []):
        record_type = record.get("type")
        params = rdata_params(record_type, record.get("rData") or {})
        if params is None or record.get("disabled"):
            continue
        kinds = {param: kind for param, _key, _label, kind in RECORD_SPECS[record_type]}
        values = {param: (_rewrite(value, template, zone)
                          if kinds[param] in NAME_KINDS or record_type == "TXT" else value)
                  for param, value in params.items()}
        name = _rewrite(str(record.get("name") or template), template, zone).lower()
        if name == zone or name.endswith("." + zone):
            copied.append((name, record_type, record.get("ttl") or 3600, values))
    return copied


def create_zone(zone):
    """Create zone as a Primary Zone and copy the template zone's records into it."""
    template = template_zone()
    call("zones/create", {"zone": zone, "type": "Primary"})
    records = _template_records(template, zone)
    source = template
    if records is None:
        source = None
        records = [(_absolute(name, zone), record_type, ttl,
                    {key: (_absolute(value, zone) if key in ("cname", "exchange") else value)
                     for key, value in values.items()})
                   for name, record_type, ttl, values in FALLBACK_RECORDS]

    def copy(record):
        name, record_type, ttl, values = record
        try:
            call("zones/records/add", {"zone": zone, "domain": name, "type": record_type,
                                       "ttl": str(ttl), **values})
            return True
        except TechnitiumError as exc:
            if exc.status == 503:
                raise
            return False  # e.g. the NS record Technitium already created for the new zone

    if len(records) > 1:
        with ThreadPoolExecutor(max_workers=min(COPY_WORKERS, len(records))) as pool:
            results = list(pool.map(copy, records))
    else:
        results = [copy(record) for record in records]
    added = sum(results)
    return {"template": source, "copied": added, "skipped": len(results) - added}


def add_record(zone, name, record_type, ttl, params):
    call("zones/records/add", {"zone": zone, "domain": name, "type": record_type,
                               "ttl": ttl, **params})


def delete_record(zone, name, record_type, params):
    call("zones/records/delete", {"zone": zone, "domain": name, "type": record_type, **params})


def delete_zone(zone):
    call("zones/delete", {"zone": zone})
