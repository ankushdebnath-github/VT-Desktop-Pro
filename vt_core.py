"""Engine of VT Desktop Pro: VirusTotal calls, saved data and reports.

No window code lives here, and nothing outside the Python standard library is used.
Files that are checked are only ever read, never opened or run.
"""
import base64
import collections
import csv
import ctypes
import hashlib
import io
import ipaddress
import json
import os
import re
import ssl
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid

VT_BASE = "https://www.virustotal.com/api/v3"
VT_GUI = "https://www.virustotal.com/gui"
DATA_DIR = os.path.join(os.path.expanduser("~"), ".vt-desktop-pro")

SMALL_UPLOAD = 32 * 1024 * 1024      # above this VirusTotal wants a special upload address
MAX_UPLOAD = 650 * 1024 * 1024
KEEP_HISTORY = 500
KEEP_RESULTS = 300
POLL_SECONDS = 20
MAX_WAIT_SECONDS = 15 * 60

COLLECTIONS = {"file": "files", "url": "urls", "domain": "domains", "ip": "ip_addresses"}
KIND_NAMES = {"file": "File", "url": "URL", "domain": "Domain", "ip": "IP address"}


# ---------------------------------------------------------------- errors
class VTError(Exception):
    """A problem worth showing to the user. `code` says which sort it is."""

    def __init__(self, message, code="other"):
        super().__init__(message)
        self.code = code


class Cancelled(Exception):
    pass


class Context:
    """What a long job uses to report progress and to notice the Stop button."""

    def __init__(self, status=None, progress=None):
        self.cancel = threading.Event()
        self.status = status or (lambda text: None)
        self.progress = progress or (lambda fraction: None)

    def check(self):
        if self.cancel.is_set():
            raise Cancelled()

    def wait(self, seconds, text=None):
        end = time.monotonic() + seconds
        while True:
            left = end - time.monotonic()
            if left <= 0:
                return
            if text:
                self.status(text.format(int(left) + 1))
            if self.cancel.wait(min(left, 1.0)):
                raise Cancelled()


# ---------------------------------------------------------------- what did the user type?
Target = collections.namedtuple("Target", "kind value label")

HASH_RE = re.compile(r"^(?:[0-9a-f]{32}|[0-9a-f]{40}|[0-9a-f]{64})$", re.I)
DOMAIN_RE = re.compile(
    r"^(?=.{4,253}$)(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9])?\.)+(?:[a-z]{2,63}|xn--[a-z0-9-]{2,59})$", re.I)


def refang(text):
    """Turn hxxp://bad[.]com back into http://bad.com (security mails write links this way)."""
    text = re.sub(r"\bhxxp", "http", text, flags=re.I)
    text = re.sub(r"\[\.\]|\(\.\)|\{\.\}|\[dot\]|\(dot\)", ".", text, flags=re.I)
    return text.replace("[:]", ":").replace("[://]", "://").replace("[@]", "@")


def as_domain(text):
    text = text.rstrip(".")
    try:
        text = text.encode("idna").decode("ascii")
    except UnicodeError:
        return None
    return text.lower() if DOMAIN_RE.match(text) else None


def as_ip(text):
    try:
        return ipaddress.ip_address(text.strip("[]"))
    except ValueError:
        return None


def classify(text, disk=True):
    """Work out what was typed. Raises VTError with a plain reason when it is not usable.

    disk=False never touches the disk or the network drives; used for pasted text."""
    text = text.strip().strip('"').strip()
    if not text:
        raise VTError("Type or paste something to check first.", "input")
    if disk and os.path.isdir(text):
        return Target("folder", os.path.abspath(text), text)
    if disk and os.path.isfile(text):
        return Target("path", os.path.abspath(text), text)
    if re.match(r"^[a-z]:[\\/]", text, re.I) or text.startswith("\\\\"):
        raise VTError("That file or folder was not found:\n" + text, "input")

    text = refang(text)
    if HASH_RE.match(text):
        return Target("file", text.lower(), text.lower())
    address = as_ip(text)
    if address:
        if not address.is_global:
            raise VTError(f"{address} is a private or reserved address. It only exists inside a network, "
                          "so VirusTotal has nothing about it.", "input")
        return Target("ip", str(address), str(address))
    if re.match(r"^https?://[^\s/]", text, re.I):
        return Target("url", text, text)
    if re.search(r"\s", text):
        raise VTError("That looks like several items. Paste them in the Bulk check tab instead.", "input")
    if "@" in text and "/" not in text:
        domain = as_domain(text.rsplit("@", 1)[1])
        if domain:
            return Target("domain", domain, domain)
    domain = as_domain(text)
    if domain and not text.lower().startswith("www."):
        return Target("domain", domain, domain)
    host = re.split(r"[/:?#]", text, maxsplit=1)[0]
    if as_domain(host) or as_ip(host):
        return Target("url", "http://" + text, "http://" + text)
    raise VTError("This is not a file, link, hash, IP address or domain:\n" + text[:200], "input")


# Endings that look like a domain ("report.pdf") but are nearly always file names in pasted text.
FILE_ENDINGS = set("""exe dll sys bat cmd ps1 vbs js jse msi scr lnk hta txt log csv xls xlsx xlsm doc docx docm
pdf ppt pptx zip rar 7z gz tar iso img jpg jpeg png gif bmp ico svg html htm php asp aspx jsp css json xml yml yaml
ini cfg conf dat db tmp bak eml msg py pyw java class jar cpp cs so bin local lan internal corp home""".split())


def extract_items(text):
    """Pull every link, hash, public IP and domain out of pasted text. Returns (targets, skipped)."""
    found, seen, skipped = [], set(), 0

    def add(target):
        key = (target.kind, target.value)
        if key not in seen:
            seen.add(key)
            found.append(target)

    for line in text.splitlines():
        line = line.strip().strip(",;")
        if not line:
            continue
        try:                                     # the simple case: one item on a line
            # Only local paths are looked up: a pasted network address must not make Windows connect to it.
            target = classify(line, disk=bool(re.match(r'^"?[a-z]:[\\/]', line, re.I)))
            if target.kind == "domain" and target.value.rsplit(".", 1)[1] in FILE_ENDINGS:
                skipped += 1
                continue
            several = target.kind == "url" and re.search(r"[,;|<>\"']", line)
            if target.kind != "folder" and not several:
                add(target)
                continue
        except VTError as problem:
            if "private or reserved" in str(problem):
                skipped += 1
                continue
        rest = refang(line)
        hits = 0
        for match in re.findall(r"https?://[^\s\"'<>|,;]+", rest, re.I):
            link = match.rstrip(").]}")
            add(Target("url", link, link))
            hits += 1
        rest = re.sub(r"https?://[^\s\"'<>|,;]+", " ", rest, flags=re.I)
        for token in re.split(r"[\s\"'<>|,;=()\[\]{}/\\]+", rest):
            token = token.strip(".:")
            if not token:
                continue
            if "@" in token:
                token = token.rsplit("@", 1)[1]
            if HASH_RE.match(token):
                add(Target("file", token.lower(), token.lower()))
                hits += 1
                continue
            address = as_ip(token) or as_ip(re.sub(r":\d+$", "", token))
            if address:
                if address.is_global:
                    add(Target("ip", str(address), str(address)))
                    hits += 1
                else:
                    skipped += 1
                continue
            domain = as_domain(token) if "." in token else None
            if domain and domain.rsplit(".", 1)[1] not in FILE_ENDINGS:
                add(Target("domain", domain, domain))
                hits += 1
        if not hits:
            skipped += 1
    return found, skipped


def object_id(target):
    if target.kind == "url":
        return base64.urlsafe_b64encode(target.value.encode("utf-8")).decode("ascii").rstrip("=")
    return target.value


def hash_file(path, ctx=None):
    digest = hashlib.sha256()
    try:
        size = os.path.getsize(path)
        done = 0
        with open(path, "rb") as handle:
            while True:
                block = handle.read(1024 * 1024)
                if not block:
                    break
                digest.update(block)
                done += len(block)
                if ctx:
                    ctx.check()
                    if size:
                        ctx.progress(min(done / size, 1.0))
    except OSError as problem:
        raise file_problem(path, problem)
    return digest.hexdigest()


def file_problem(path, problem):
    name = os.path.basename(path)
    if getattr(problem, "winerror", None) in (225, 226):
        return VTError(f"Windows security blocked reading {name} because it already sees it as a threat.\n"
                       "Treat the file as dangerous.", "file")
    if isinstance(problem, PermissionError):
        return VTError(f"No permission to read {name}, or another program has it locked.", "file")
    return VTError(f"Could not read {name}: {problem.strerror or problem}", "file")


# ---------------------------------------------------------------- talking to VirusTotal
class UploadBody:
    """Sends a file piece by piece, so a large file never sits in memory."""

    def __init__(self, path, ctx):
        self.boundary = uuid.uuid4().hex
        name = os.path.basename(path)
        name = re.sub(r"[\r\n]", "_", name).replace("\\", "_").replace('"', "%22")
        self.head = (f'--{self.boundary}\r\nContent-Disposition: form-data; name="file"; filename="{name}"\r\n'
                     "Content-Type: application/octet-stream\r\n\r\n").encode("utf-8", "replace")
        self.tail = f"\r\n--{self.boundary}--\r\n".encode("ascii")
        self.handle = open(path, "rb")
        self.size = os.fstat(self.handle.fileno()).st_size
        self.length = len(self.head) + self.size + len(self.tail)
        self.sent = 0
        self.ctx = ctx
        self.parts = [io.BytesIO(self.head), self.handle, io.BytesIO(self.tail)]

    def read(self, amount=65536):
        self.ctx.check()
        while self.parts:
            block = self.parts[0].read(amount)
            if block:
                self.sent += len(block)
                self.ctx.progress(self.sent / self.length)
                return block
            self.parts.pop(0)
        return b""

    def close(self):
        self.handle.close()


class VTClient:
    def __init__(self, api_key, per_minute=4, on_call=None):
        self.api_key = api_key
        self.per_minute = max(1, int(per_minute))
        self.on_call = on_call or (lambda: None)
        self.calls = collections.deque()

    # -- one call -------------------------------------------------
    def throttle(self, ctx):
        now = time.monotonic()
        while self.calls and now - self.calls[0] >= 60:
            self.calls.popleft()
        if len(self.calls) >= self.per_minute:
            ctx.wait(60 - (now - self.calls[0]) + 0.2,
                     f"Limit is {self.per_minute} lookups a minute. Continuing in {{}} s…")
            self.calls.popleft()
        self.calls.append(time.monotonic())

    def call(self, method, path, ctx, data=None, headers=None, timeout=45):
        url = path if path.startswith("http") else f"{VT_BASE}/{path}"
        for attempt in range(3):
            ctx.check()
            self.throttle(ctx)
            request = urllib.request.Request(url, data=data, method=method, headers=headers or {})
            request.add_header("Accept", "application/json")
            request.add_header("User-Agent", "vt-desktop-pro")
            # "unredirected": the key is never passed on if a server points us somewhere else
            request.add_unredirected_header("x-apikey", self.api_key)
            self.on_call()
            try:
                with urllib.request.urlopen(request, timeout=timeout) as answer:
                    return json.loads(answer.read().decode("utf-8"))
            except urllib.error.HTTPError as problem:
                code, message = self.read_problem(problem)
                if problem.code == 429 and attempt < 2 and not hasattr(data, "read"):
                    ctx.wait(60, "VirusTotal says the limit is used up. Trying again in {} s…")
                    continue
                raise self.explain(problem.code, code, message)
            except ssl.SSLCertVerificationError as problem:
                raise self.certificate_problem(problem)
            except urllib.error.URLError as problem:
                if isinstance(problem.reason, ssl.SSLCertVerificationError):
                    raise self.certificate_problem(problem.reason)
                raise VTError(f"Could not reach VirusTotal. Check the internet connection.\n({problem.reason})",
                              "network")
            except (TimeoutError, OSError) as problem:
                raise VTError(f"The connection to VirusTotal broke. Try again.\n({problem})", "network")
            except ValueError:
                raise VTError("VirusTotal sent an answer that could not be read. A proxy or firewall page may "
                              "be in the way.", "network")

    @staticmethod
    def certificate_problem(problem):
        return VTError("The secure connection could not be verified. A firewall that inspects HTTPS traffic "
                       f"can cause this.\n({getattr(problem, 'verify_message', problem)})", "network")

    @staticmethod
    def read_problem(problem):
        try:
            error = json.loads(problem.read().decode("utf-8")).get("error", {})
            return str(error.get("code", "")), str(error.get("message", ""))
        except (ValueError, OSError, AttributeError):
            return "", ""

    @staticmethod
    def explain(status, code, message):
        if status == 401:
            return VTError("VirusTotal did not accept the API key. Check it in Settings.", "auth")
        if status == 403:
            return VTError("This API key is not allowed to do that (it may need a paid plan).", "forbidden")
        if status == 404:
            return VTError("VirusTotal does not know this item yet.", "notfound")
        if status == 429:
            return VTError("The VirusTotal limit for this API key is used up. "
                           "The free daily limit starts again at 05:30 India time (00:00 UTC).", "quota")
        if status == 413:
            return VTError("The file is too large for VirusTotal.", "file")
        return VTError(f"VirusTotal answered with error {status}. {message or code}".strip(), "other")

    # -- the things the app does -----------------------------------
    def lookup(self, target, ctx):
        ident = urllib.parse.quote(object_id(target), safe="")
        return self.call("GET", f"{COLLECTIONS[target.kind]}/{ident}", ctx)

    def related(self, target, relation, ctx):
        ident = urllib.parse.quote(object_id(target), safe="")
        return self.call("GET", f"{COLLECTIONS[target.kind]}/{ident}/{relation}?limit=20", ctx)

    def upload(self, path, ctx):
        """Send the file. Returns the id of the analysis that VirusTotal started."""
        try:
            body = UploadBody(path, ctx)
        except OSError as problem:
            raise file_problem(path, problem)
        try:
            if body.size > MAX_UPLOAD:
                raise VTError("VirusTotal accepts files up to 650 MB.", "file")
            address = "files"
            if body.size > SMALL_UPLOAD:
                address = self.call("GET", "files/upload_url", ctx)["data"]
                host = urllib.parse.urlsplit(address)
                if host.scheme != "https" or not ("." + (host.hostname or "")).endswith(".virustotal.com"):
                    raise VTError("VirusTotal gave an unexpected upload address, so nothing was sent.", "other")
            ctx.status("Uploading…")
            answer = self.call("POST", address, ctx, data=body, timeout=300, headers={
                "Content-Type": f"multipart/form-data; boundary={body.boundary}",
                "Content-Length": str(body.length)})
        finally:
            body.close()
        return answer["data"]["id"]

    def submit_url(self, link, ctx):
        data = urllib.parse.urlencode({"url": link}).encode("ascii")
        return self.call("POST", "urls", ctx, data=data, headers={
            "Content-Type": "application/x-www-form-urlencoded"})["data"]["id"]

    def rescan(self, target, ctx):
        ident = urllib.parse.quote(object_id(target), safe="")
        return self.call("POST", f"{COLLECTIONS[target.kind]}/{ident}/analyse", ctx, data=b"")["data"]["id"]

    def wait_for(self, analysis_id, ctx):
        """Wait until the scan is finished. Returns False if it is still running after a long time."""
        started = time.monotonic()
        while time.monotonic() - started < MAX_WAIT_SECONDS:
            passed = int(time.monotonic() - started)
            ctx.wait(POLL_SECONDS, f"VirusTotal is scanning ({passed // 60} min {passed % 60:02d} s so far). "
                                   "Next look in {} s…")
            ctx.status("Asking VirusTotal whether the scan is finished…")
            answer = self.call("GET", "analyses/" + urllib.parse.quote(analysis_id, safe=""), ctx)
            if answer["data"]["attributes"].get("status") == "completed":
                return True
        return False


# ---------------------------------------------------------------- making sense of the answer
def when(stamp):
    try:
        return time.strftime("%d %b %Y, %H:%M", time.localtime(int(stamp))) if stamp else ""
    except (TypeError, ValueError, OSError, OverflowError):
        return ""


def readable_size(size):
    try:
        number = float(size)
    except (TypeError, ValueError):
        return ""
    for unit in ("bytes", "KB", "MB", "GB"):
        if number < 1024 or unit == "GB":
            return f"{int(number)} bytes" if unit == "bytes" else f"{number:.1f} {unit} ({int(size):,} bytes)"
        number /= 1024


def threat_level(malicious, suspicious, total):
    if total == 0:
        return "NOT SCANNED"
    if malicious == 0 and suspicious == 0:
        return "NO DETECTIONS"
    if malicious < 5:
        return "SUSPICIOUS"
    if malicious < 15:
        return "MALICIOUS"
    return "CRITICAL"


ADVICE = {
    "NOT SCANNED": "No engine has given a result yet. Press Re-scan to ask for one.",
    "NO DETECTIONS": "No engine flagged it. This is a good sign, not a guarantee: new threats can be missed.",
    "SUSPICIOUS": "Only a few engines flagged it. It may be a false alarm. Check which engines and why.",
    "MALICIOUS": "Several engines agree. Treat it as dangerous: do not open it.",
    "CRITICAL": "Most likely real malware or a real attack site. Do not open it; isolate the PC if it already ran.",
}


def summarise(data):
    """Turn a VirusTotal answer into what the window and the reports show."""
    item = data["data"]
    attr = item.get("attributes") or {}
    kind = {"file": "file", "url": "url", "domain": "domain", "ip_address": "ip"}.get(item.get("type"), "file")
    stats = attr.get("last_analysis_stats") or {}
    malicious = int(stats.get("malicious") or 0)
    suspicious = int(stats.get("suspicious") or 0)
    # Engines that timed out or cannot read this file type gave no opinion, so they are not counted.
    total = malicious + suspicious + int(stats.get("undetected") or 0) + int(stats.get("harmless") or 0)
    level = threat_level(malicious, suspicious, total)
    label = (attr.get("popular_threat_classification") or {}).get("suggested_threat_label") or ""

    facts = []

    def add(name, value):
        if value is None or value == "" or value == []:
            return
        if isinstance(value, (list, tuple)):
            value = ", ".join(str(part) for part in value)
        facts.append((name, str(value)))

    names = attr.get("names") or []
    if kind == "file":
        title = attr.get("meaningful_name") or (names[0] if names else item.get("id", ""))
        ident = attr.get("sha256") or item.get("id", "")
        add("File name", title)
        add("Threat name", label)
        add("Type", attr.get("type_description"))
        add("Size", readable_size(attr.get("size")))
        add("SHA256", ident)
        add("SHA1", attr.get("sha1"))
        add("MD5", attr.get("md5"))
        signature = attr.get("signature_info") or {}
        if signature:
            signer = str(signature.get("signers") or "").split(";")[0].strip()
            add("Signature", f"{signature.get('verified') or 'Not verified'}{' - ' + signer if signer else ''}")
            add("Product", signature.get("product"))
        add("First seen", when(attr.get("first_submission_date")))
        add("Times submitted", attr.get("times_submitted"))
        others = [name for name in names if name != title][:8]
        add("Other names", others)
    elif kind == "url":
        title = ident = attr.get("url") or item.get("id", "")
        add("URL", title)
        final = attr.get("last_final_url")
        add("Leads to", final if final != title else None)
        add("Page title", attr.get("title"))
        add("Server answer", attr.get("last_http_response_code"))
        add("Threat name", attr.get("threat_names"))
        add("First seen", when(attr.get("first_submission_date")))
    elif kind == "domain":
        title = ident = item.get("id", "")
        add("Domain", title)
        add("Registrar", attr.get("registrar"))
        add("Registered on", when(attr.get("creation_date")))
        records = [f"{r.get('type')} {r.get('value')}" for r in attr.get("last_dns_records") or []
                   if isinstance(r, dict) and r.get("type") in ("A", "AAAA", "MX", "NS")]
        add("DNS records", records[:10])
    else:
        title = ident = item.get("id", "")
        add("IP address", title)
        add("Owner", attr.get("as_owner"))
        add("Network", attr.get("network"))
        add("AS number", attr.get("asn"))
        add("Country", attr.get("country"))

    categories = attr.get("categories")
    if isinstance(categories, dict):
        add("Categories", sorted(set(str(value) for value in categories.values())))
    add("Tags", attr.get("tags"))
    add("Reputation", attr.get("reputation"))
    votes = attr.get("total_votes") or {}
    if votes:
        add("Community votes", f"{votes.get('malicious', 0)} bad, {votes.get('harmless', 0)} good")
    for box, verdict in list((attr.get("sandbox_verdicts") or {}).items())[:6]:
        words = [str(verdict.get("category") or "")] + [str(n) for n in verdict.get("malware_names") or []]
        add(f"Sandbox: {box}", ", ".join(word for word in words if word))
    rules = attr.get("crowdsourced_yara_results") or []
    add("YARA rules matched", [str(rule.get("rule_name")) for rule in rules[:8]])

    scanned = attr.get("last_analysis_date")
    age = int((time.time() - scanned) // 86400) if isinstance(scanned, (int, float)) and scanned else None
    if scanned:
        add("Last scanned", when(scanned) + (f" ({age} days ago)" if age and age > 1 else ""))

    engines = []
    for name, result in (attr.get("last_analysis_results") or {}).items():
        engines.append((name, str(result.get("category") or "undetected"),
                        str(result.get("result") or "-"), str(result.get("engine_update") or "")))
    order = {"malicious": 0, "suspicious": 1, "harmless": 2, "undetected": 3}
    engines.sort(key=lambda row: (order.get(row[1], 4), row[0].lower()))

    page = {"file": "file", "url": "url", "domain": "domain", "ip": "ip-address"}[kind]
    link = f"{VT_GUI}/{page}/{urllib.parse.quote(str(item.get('id', '')), safe='')}"
    return {"kind": kind, "id": ident, "title": str(title), "level": level, "malicious": malicious,
            "suspicious": suspicious, "total": total, "label": label, "facts": facts, "engines": engines,
            "link": link, "age_days": age, "advice": ADVICE[level]}


def target_of(summary):
    return Target(summary["kind"], summary["id"], summary["title"])


RELATIONS = {
    "file": [("contacted_domains", "Domains it contacts"), ("contacted_ips", "IPs it contacts"),
             ("contacted_urls", "URLs it contacts"), ("execution_parents", "Files that start it"),
             ("bundled_files", "Files inside it")],
    "domain": [("resolutions", "IPs it used"), ("subdomains", "Subdomains"),
               ("communicating_files", "Files that contact it")],
    "ip": [("resolutions", "Domains on it"), ("communicating_files", "Files that contact it")],
    "url": [("last_serving_ip_address", "Server IP"), ("network_location", "Domain or IP")],
}


def related_rows(answer, asked_kind):
    """Rows of (kind, value to look up, what to show, detections)."""
    items = answer.get("data") or []
    if isinstance(items, dict):
        items = [items]
    rows = []
    for item in items:
        attr = item.get("attributes") or {}
        stats = attr.get("last_analysis_stats") or {}
        kind = {"file": "file", "url": "url", "domain": "domain", "ip_address": "ip"}.get(item.get("type"))
        value = show = str(item.get("id", ""))
        if item.get("type") == "resolution":
            if asked_kind == "ip":
                kind, value = "domain", attr.get("host_name")
                stats = attr.get("host_name_last_analysis_stats") or {}
            else:
                kind, value = "ip", attr.get("ip_address")
                stats = attr.get("ip_address_last_analysis_stats") or {}
            show = f"{value}   (seen {when(attr.get('date'))})"
        elif kind == "url":
            value = show = attr.get("url") or value
        elif kind == "file" and attr.get("meaningful_name"):
            show = f"{attr['meaningful_name']}   ({value})"
        if not kind or not value:
            continue
        total = sum(int(stats.get(k) or 0) for k in ("malicious", "suspicious", "undetected", "harmless"))
        bad = int(stats.get("malicious") or 0) + int(stats.get("suspicious") or 0)
        rows.append((kind, value, show, f"{bad} / {total}" if total else "-", bad))
    return rows


# ---------------------------------------------------------------- saved settings, history and results
class _Blob(ctypes.Structure):
    _fields_ = [("size", ctypes.c_uint32), ("data", ctypes.POINTER(ctypes.c_char))]


def _dpapi(raw, protect):
    """Windows' own encryption: only this Windows user on this PC can turn it back."""
    crypt32, kernel32 = ctypes.WinDLL("crypt32"), ctypes.WinDLL("kernel32")
    kernel32.LocalFree.argtypes = [ctypes.c_void_p]
    buffer = ctypes.create_string_buffer(raw, len(raw))
    source, result = _Blob(len(raw), ctypes.cast(buffer, ctypes.POINTER(ctypes.c_char))), _Blob()
    action = crypt32.CryptProtectData if protect else crypt32.CryptUnprotectData
    if not action(ctypes.byref(source), None, None, None, None, 1, ctypes.byref(result)):
        raise OSError("Windows could not encrypt or decrypt the key")
    try:
        return ctypes.string_at(result.data, result.size)
    finally:
        kernel32.LocalFree(result.data)


class Store:
    def __init__(self, folder=None, old_history=()):
        self.folder = folder or DATA_DIR
        self.results = os.path.join(self.folder, "results")
        os.makedirs(self.results, exist_ok=True)
        self.lock = threading.RLock()
        self.settings = {"per_minute": 4, "per_day": 500, "uploads": "ask"}
        self.settings.update(self._load("settings.json", dict))
        self.history = self._load("history.json", list)
        if not self.settings.get("old_history_read"):
            self._read_old_history(old_history)

    def _path(self, name):
        return os.path.join(self.folder, name)

    def _load(self, name, kind):
        path = self._path(name)
        try:
            with open(path, encoding="utf-8") as handle:
                value = json.load(handle)
            if isinstance(value, kind):
                return value
        except FileNotFoundError:
            return kind()
        except (OSError, ValueError):
            pass
        try:                                     # damaged: keep it aside instead of losing it
            os.replace(path, path + ".damaged")
        except OSError:
            pass
        return kind()

    def _save(self, path, value):
        with self.lock:
            temporary = path + ".new"
            with open(temporary, "w", encoding="utf-8") as handle:
                json.dump(value, handle, ensure_ascii=False, indent=1)
            os.replace(temporary, path)

    def _read_old_history(self, paths):
        """Bring in vt_history.json written by the first version of this program."""
        for path in paths:
            try:
                with open(path, encoding="utf-8") as handle:
                    rows = json.load(handle)
                for row in rows:
                    stamp = time.mktime(time.strptime(row["time"]))
                    self.history.append({"time": stamp, "target": str(row["target"]), "kind": "", "id": "",
                                         "level": "", "score": ""})
            except (OSError, ValueError, KeyError, TypeError):
                continue
            self.history.sort(key=lambda row: row.get("time", 0))
            self._save(self._path("history.json"), self.history)
            break
        self.settings["old_history_read"] = True
        self.save_settings()

    def save_settings(self):
        self._save(self._path("settings.json"), self.settings)

    # -- API key
    def load_key(self):
        if os.environ.get("VT_API_KEY"):
            return os.environ["VT_API_KEY"].strip()
        saved = self.settings.get("key")
        if saved and sys.platform == "win32":
            try:
                return _dpapi(base64.b64decode(saved), False).decode("utf-8")
            except (OSError, ValueError):
                return ""
        return ""

    def save_key(self, key):
        self.settings.pop("key", None)
        if key:
            self.settings["key"] = base64.b64encode(_dpapi(key.encode("utf-8"), True)).decode("ascii")
        self.save_settings()

    # -- how many lookups were used today (VirusTotal counts days in UTC)
    def count_call(self):
        with self.lock:
            today = time.strftime("%Y-%m-%d", time.gmtime())
            if self.settings.get("day") != today:
                self.settings.update(day=today, used=0)
            self.settings["used"] = self.settings.get("used", 0) + 1
            self.save_settings()

    def used_today(self):
        return self.settings.get("used", 0) if self.settings.get("day") == time.strftime(
            "%Y-%m-%d", time.gmtime()) else 0

    # -- results and history
    def _result_path(self, kind, ident):
        name = hashlib.sha256(f"{kind}:{ident}".encode("utf-8")).hexdigest()[:40]
        return os.path.join(self.results, name + ".json")

    def remember(self, asked, data, summary):
        with self.lock:
            self._save(self._result_path(summary["kind"], summary["id"]), {"saved": time.time(), "data": data})
            self.history.append({"time": time.time(), "target": asked, "kind": summary["kind"],
                                 "id": summary["id"], "level": summary["level"],
                                 "score": f"{summary['malicious'] + summary['suspicious']} / {summary['total']}"})
            del self.history[:-KEEP_HISTORY]
            self._save(self._path("history.json"), self.history)
            files = sorted((entry for entry in os.scandir(self.results) if entry.name.endswith(".json")),
                           key=lambda entry: entry.stat().st_mtime)
            for entry in files[:-KEEP_RESULTS]:
                os.remove(entry.path)

    def recall(self, kind, ident, max_age=None):
        try:
            with open(self._result_path(kind, ident), encoding="utf-8") as handle:
                saved = json.load(handle)
            if max_age is None or time.time() - saved["saved"] <= max_age:
                return saved["data"], saved["saved"]
        except (OSError, ValueError, KeyError, TypeError):
            pass
        return None

    def clear_history(self):
        with self.lock:
            self.history = []
            self._save(self._path("history.json"), self.history)
            for entry in os.scandir(self.results):
                if entry.name.endswith(".json"):
                    os.remove(entry.path)


# ---------------------------------------------------------------- reports
def as_text(summary):
    """Short plain text, ready to paste in a mail or a ticket."""
    lines = [f"VirusTotal result: {summary['level']}",
             f"Detections: {summary['malicious']} malicious, {summary['suspicious']} suspicious, "
             f"out of {summary['total']} engines", ""]
    lines += [f"{name}: {value}" for name, value in summary["facts"]]
    flagged = [row for row in summary["engines"] if row[1] in ("malicious", "suspicious")]
    if flagged:
        lines += ["", "Flagged by:"] + [f"  {row[0]}: {row[2]}" for row in flagged]
    return "\n".join(lines + ["", summary["link"]])


def safe_cell(value):
    """Stop Excel from treating a hostile file name or URL as a formula."""
    value = str(value)
    return "'" + value if value[:1] in ("=", "+", "-", "@", "\t", "\r") and len(value) > 1 else value


def write_csv(path, header, rows):
    with open(path, "w", encoding="utf-8-sig", newline="") as handle:
        writer = csv.writer(handle)
        writer.writerow(header)
        writer.writerows([safe_cell(value) for value in row] for row in rows)


HELVETICA = [278, 278, 355, 556, 556, 889, 667, 191, 333, 333, 389, 584, 278, 333, 278, 278] + [556] * 10 + [
    278, 278, 584, 584, 584, 556, 1015, 667, 667, 722, 722, 667, 611, 778, 722, 278, 500, 667, 556, 833, 722, 778,
    667, 778, 722, 667, 611, 722, 667, 944, 667, 667, 611, 278, 278, 278, 469, 556, 333, 556, 556, 500, 556, 556,
    278, 556, 556, 222, 222, 500, 222, 833, 556, 556, 556, 556, 333, 500, 278, 556, 500, 722, 500, 500, 500, 334,
    260, 334, 584]


class SimplePDF:
    """Just enough PDF for the report: A4 pages, wrapped text, coloured boxes."""
    WIDTH, HEIGHT, MARGIN = 595, 842, 42

    def __init__(self):
        self.pages, self.y = [], 0
        self.new_page()

    def new_page(self):
        self.pages.append([])
        self.y = self.HEIGHT - self.MARGIN

    @staticmethod
    def width(text, size, bold=False):
        units = sum(HELVETICA[ord(c) - 32] if 32 <= ord(c) < 127 else 600 for c in text)
        return units * size / 1000 * (1.08 if bold else 1)

    def wrap(self, text, size, room, bold=False):
        lines = []
        for part in str(text).splitlines() or [""]:
            line = ""
            for word in part.split(" "):
                trial = f"{line} {word}" if line else word
                if self.width(trial, size, bold) <= room:
                    line = trial
                    continue
                if line:
                    lines.append(line)
                while self.width(word, size, bold) > room:      # one very long word, such as a URL
                    cut = len(word)
                    while cut > 1 and self.width(word[:cut], size, bold) > room:
                        cut -= 1
                    lines.append(word[:cut])
                    word = word[cut:]
                line = word
            lines.append(line)
        return lines

    def need(self, height):
        if self.y - height < self.MARGIN:
            self.new_page()
            return True
        return False

    def box(self, x, y, width, height, colour):
        self.pages[-1].append("%.3f %.3f %.3f rg %.1f %.1f %.1f %.1f re f" % (*colour, x, y, width, height))

    def text(self, x, y, text, size=10, bold=False, colour=(0.13, 0.15, 0.2)):
        raw = text.encode("cp1252", "replace").replace(b"\\", b"\\\\").replace(b"(", b"\\(").replace(b")", b"\\)")
        raw = re.sub(rb"[\x00-\x1f]", b" ", raw)
        self.pages[-1].append("BT %.3f %.3f %.3f rg /%s %s Tf %.1f %.1f Td (%s) Tj ET" % (
            *colour, "F2" if bold else "F1", size, x, y, raw.decode("latin-1")))

    def save(self, path):
        objects = [b"<< /Type /Catalog /Pages 2 0 R >>", b"",
                   b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>",
                   b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>"]
        kids = []
        for number, page in enumerate(self.pages, 1):
            foot = f"Page {number} of {len(self.pages)}"
            page.append("BT 0.45 0.48 0.55 rg /F1 8 Tf %.1f 24 Td (%s) Tj ET" % (
                self.WIDTH - self.MARGIN - self.width(foot, 8), foot))
            stream = "\n".join(page).encode("latin-1")
            objects.append(b"<< /Length %d >>\nstream\n%s\nendstream" % (len(stream), stream))
            objects.append(b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 %d %d] /Contents %d 0 R "
                           b"/Resources << /Font << /F1 3 0 R /F2 4 0 R >> >> >>" % (
                               self.WIDTH, self.HEIGHT, len(objects)))
            kids.append(len(objects))
        objects[1] = b"<< /Type /Pages /Count %d /Kids [%s] >>" % (
            len(kids), b" ".join(b"%d 0 R" % kid for kid in kids))
        out, places = bytearray(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n"), []
        for number, body in enumerate(objects, 1):
            places.append(len(out))
            out += b"%d 0 obj\n%s\nendobj\n" % (number, body)
        start = len(out)
        out += b"xref\n0 %d\n0000000000 65535 f \n" % (len(objects) + 1)
        out += b"".join(b"%010d 00000 n \n" % place for place in places)
        out += b"trailer << /Size %d /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n" % (len(objects) + 1, start)
        with open(path, "wb") as handle:
            handle.write(out)


PDF_COLOURS = {"NO DETECTIONS": (0.09, 0.55, 0.33), "NOT SCANNED": (0.4, 0.44, 0.52),
               "SUSPICIOUS": (0.75, 0.47, 0.05), "MALICIOUS": (0.8, 0.25, 0.16), "CRITICAL": (0.68, 0.09, 0.16)}


def write_pdf(path, summary):
    pdf = SimplePDF()
    left, room = pdf.MARGIN, pdf.WIDTH - 2 * pdf.MARGIN
    pdf.text(left, pdf.y - 14, "Malware Intelligence Report", 19, True)
    pdf.text(left, pdf.y - 30, "Source: VirusTotal. Report made on " + time.strftime("%d %b %Y, %H:%M"), 9,
             colour=(0.45, 0.48, 0.55))
    pdf.y -= 46
    pdf.box(left, pdf.y - 52, room, 52, PDF_COLOURS[summary["level"]])
    white = (1, 1, 1)
    pdf.text(left + 14, pdf.y - 23, summary["level"], 16, True, white)
    pdf.text(left + 14, pdf.y - 41, f"{summary['malicious']} malicious and {summary['suspicious']} suspicious "
                                    f"out of {summary['total']} engines", 10, colour=white)
    pdf.y -= 70
    for line in pdf.wrap(summary["advice"], 10, room):
        pdf.text(left, pdf.y, line, 10)
        pdf.y -= 14
    pdf.y -= 8

    def heading(text):
        pdf.need(50)
        pdf.text(left, pdf.y - 12, text, 13, True)
        pdf.y -= 28

    heading("Details")
    for name, value in summary["facts"] + [("Full report", summary["link"])]:
        lines = pdf.wrap(value, 9, room - 125)
        for number, line in enumerate(lines):
            pdf.need(13)
            if number == 0:
                for extra, part in enumerate(pdf.wrap(name, 9, 115, True)[:1]):
                    pdf.text(left, pdf.y, part, 9, True)
            pdf.text(left + 125, pdf.y, line, 9)
            pdf.y -= 13
        pdf.y -= 2
    pdf.y -= 8

    heading("Engine Detection Results")

    def table_head():
        pdf.box(left, pdf.y - 4, room, 15, (0.91, 0.93, 0.96))
        for x, title in ((6, "Engine"), (170, "Verdict"), (270, "Result")):
            pdf.text(left + x, pdf.y, title, 8.5, True)
        pdf.y -= 16

    table_head()
    for engine, category, result, _ in summary["engines"]:
        lines = pdf.wrap(result, 8.5, room - 276)
        if pdf.need(12 * len(lines)):
            pdf.y -= 10
            table_head()
        bad = category in ("malicious", "suspicious")
        colour = (0.72, 0.13, 0.13) if bad else (0.13, 0.15, 0.2)
        pdf.text(left + 6, pdf.y, pdf.wrap(engine, 8.5, 158)[0], 8.5, bad, colour)
        pdf.text(left + 170, pdf.y, category, 8.5, bad, colour)
        for line in lines:
            pdf.text(left + 270, pdf.y, line, 8.5, False, colour)
            pdf.y -= 12
    if not summary["engines"]:
        pdf.text(left + 6, pdf.y, "No engine results yet.", 8.5)
    pdf.save(path)
