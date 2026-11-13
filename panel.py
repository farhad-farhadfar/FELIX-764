#!/usr/bin/env python3
"""FELIX-764 recon dashboard for recon_engine (Python stdlib only).

The panel reads the cumulative, sorted HTTPX inventory produced by recon_engine.go.
"""

import argparse
import base64
from collections import Counter
import functools
import gzip
import hashlib
import heapq
import hmac
import ipaddress
import json
import os
import re
import secrets
import shutil
import signal
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse, urlunparse
from http.cookies import SimpleCookie

BASE = os.path.abspath(os.path.expanduser(os.environ.get("RECON_BASE", "~/recon")))
USER = os.environ.get("PANEL_USER", "admin")
PASSWORD = os.environ.get("PANEL_PASSWORD", "")
P = os.path.join
OK_C = re.compile(r"^[A-Za-z0-9_-]{1,80}$")
OK_DIR = re.compile(r"^[A-Za-z0-9*._-]{1,253}$")
OK_SCOPE_LABEL = re.compile(r"^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$")
STATE_F = P(BASE, "panel_state.json")
AUTH_F = P(BASE, "panel_auth.json")
SESSIONS = {}
_AUTH_LOCK = threading.RLock()
SIG_TYPES = ["new_asset", "new_ip", "new_service", "http_change", "takeover", "js_changed"]
SEVERITIES = ("INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL")
COMPANY_STATE_DIR = P(BASE, "company_state")
COMPANY_PAGE_SIZE = 50
COMPANY_STATE_LIMIT = 5000
IMPORT_ITEM_LIMIT = 500
RECOMMENDATION_HOST_LIMIT = 50000
NETWORK_LARGE_V4 = 65536
NETWORK_LARGE_V6 = 256
WORDLIST_DIR = P(BASE, "wordlists")
WORDLIST_NAMES = ("small", "medium", "large")
_COMPANY_STATE_LOCK = threading.RLock()
_NETWORK_DISCOVERY_SLOTS = threading.BoundedSemaphore(1)

FAVICON_SVG = """<svg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 64 64'><rect width='64' height='64' rx='16' fill='#111'/><g fill='none' stroke='#f2183d' stroke-width='3'><circle cx='32' cy='32' r='22'/><circle cx='32' cy='32' r='12'/><path d='M32 6v8M32 50v8M6 32h8M50 32h8'/></g><path d='M32 32 49 18a22 22 0 0 1 5 14Z' fill='#f2183d' opacity='.78'/><circle cx='32' cy='32' r='4' fill='#fff'/></svg>"""


def _password_hash(password, salt=None):
    salt = salt or secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 310000)
    return salt.hex(), digest.hex()


def auth_state():
    raw = read_json(AUTH_F, {}) or {}
    if not isinstance(raw, dict): raw = {}
    if not isinstance(raw.get("devices"), dict): raw["devices"] = {}
    return raw


def auth_configured():
    state = auth_state()
    return bool((state.get("username") and state.get("password_hash")) or PASSWORD)


def verify_credentials(username, password):
    state = auth_state()
    if state.get("password_hash") and state.get("salt"):
        _, digest = _password_hash(password, bytes.fromhex(state["salt"]))
        return hmac.compare_digest(str(username), str(state.get("username"))) and hmac.compare_digest(digest, state["password_hash"])
    return bool(PASSWORD and hmac.compare_digest(str(username), USER) and hmac.compare_digest(str(password), PASSWORD))


def save_credentials(username, password, telegram_token="", telegram_chat_id=""):
    salt, digest = _password_hash(password)
    state = auth_state()
    state.update({"username": username, "salt": salt, "password_hash": digest})
    if telegram_token: state["telegram_token"] = telegram_token
    if telegram_chat_id: state["telegram_chat_id"] = telegram_chat_id
    write_json(AUTH_F, state)
    try: os.chmod(AUTH_F, 0o600)
    except OSError: pass
    if telegram_token or telegram_chat_id:
        update_recon_env({"TELEGRAM_BOT_TOKEN": telegram_token, "CHAT_ID": telegram_chat_id})


def update_recon_env(values):
    path = os.path.expanduser("~/.recon_env")
    current = {}
    try:
        for raw in open(path, encoding="utf-8", errors="ignore"):
            line = raw.strip().removeprefix("export ")
            if "=" in line and not line.startswith("#"):
                key, value = line.split("=", 1); current[key.strip()] = value.strip().strip("\"'")
    except OSError: pass
    for key, value in values.items():
        if value is not None: current[key] = str(value)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as stream:
        for key in sorted(current): stream.write(f"{key}={json.dumps(current[key])}\n")
    os.replace(tmp, path); os.chmod(path, 0o600)


LOGIN_PAGE = """<!doctype html><html><head><meta charset='utf-8'><meta name='viewport' content='width=device-width'><title>FELIX-764 Login</title><link rel='icon' href='/favicon.svg'><style>body{margin:0;background:#080808;color:#eee;font:14px system-ui;display:grid;place-items:center;min-height:100vh}.box{width:min(390px,calc(100% - 40px));background:#131313;border:1px solid #292929;border-radius:10px;padding:28px;box-shadow:0 24px 80px #000}.brand{font-size:24px;font-weight:800;margin-bottom:22px}.brand b{color:#e91535}.brand i{color:#777;font-style:normal}input,button{box-sizing:border-box;width:100%;padding:12px;margin:7px 0;border-radius:6px;border:1px solid #333;background:#0b0b0b;color:#fff}button{background:#e91535;border:0;font-weight:700;cursor:pointer}.err{color:#df727f;min-height:20px}</style></head><body><form class='box' onsubmit='login(event)'><div class='brand'>FELIX<i>-</i><b>764</b></div><input id='u' autocomplete='username' placeholder='Username' required><input id='p' type='password' autocomplete='current-password' placeholder='Password' required><div id='e' class='err'></div><button>Sign in</button></form><script>async function login(e){e.preventDefault();const r=await fetch('/api/login',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({username:u.value,password:p.value})});const j=await r.json();if(r.ok)location='/';else document.querySelector('#e').textContent=j.message||'Login failed'}</script></body></html>"""

SIGNUP_PAGE = LOGIN_PAGE.replace("Login</title>", "Setup</title>").replace("autocomplete='current-password'", "autocomplete='new-password'").replace("Sign in</button>", "Create account</button>").replace("'/api/login'", "'/farhad/signup'").replace("body:JSON.stringify({username:u.value,password:p.value})", "body:JSON.stringify({username:u.value,password:p.value,telegram_token:t.value,telegram_chat_id:c.value})").replace("<div id='e'", "<input id='t' placeholder='Telegram bot token' required><input id='c' placeholder='Telegram chat ID' required><div id='e'")


def lines(path):
    try:
        with open(path, encoding="utf-8", errors="ignore") as f:
            return [line.strip() for line in f if line.strip()]
    except OSError:
        return []


def bounded_lines(path, limit):
    """Read at most limit non-empty lines without retaining the whole file."""
    result = []
    if limit <= 0:
        return result
    try:
        with open(path, encoding="utf-8", errors="ignore") as stream:
            for raw in stream:
                value = raw.strip()
                if value:
                    result.append(value)
                    if len(result) >= limit:
                        break
    except OSError:
        pass
    return result


_LC = {}


def _file_sig(path):
    try:
        st = os.stat(path)
        return (st.st_mtime_ns, st.st_size)
    except OSError:
        return None


def count_lines(path):
    """Non-empty line count, re-read only when the file changed."""
    sig = _file_sig(path)
    hit = _LC.get(("n", path))
    if hit and hit[0] == sig:
        return hit[1]
    n = 0
    try:
        with open(path, "rb") as f:
            for line in f:
                if line.strip():
                    n += 1
    except OSError:
        n = 0
    if len(_LC) > 4000:
        _LC.clear()
    _LC[("n", path)] = (sig, n)
    return n


def cached_lines(path):
    sig = _file_sig(path)
    hit = _LC.get(("l", path))
    if hit and hit[0] == sig:
        return hit[1]
    value = lines(path)
    if len(_LC) > 4000:
        _LC.clear()
    _LC[("l", path)] = (sig, value)
    return value


def mtime(path):
    try:
        return int(os.path.getmtime(path))
    except OSError:
        return 0


def read_json(path, default=None):
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError, TypeError):
        return default


def write_json(path, obj):
    try:
        os.makedirs(os.path.dirname(path), exist_ok=True)
        tmp = path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(obj, f, ensure_ascii=False, separators=(",", ":"))
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
    except OSError:
        pass


def company_state_path(company):
    if not OK_C.fullmatch(str(company or "")):
        raise ValueError("Invalid company name")
    return P(BASE, "company_state", company + ".json")


def load_company_state(company):
    """Small company-level state; network prefixes are never expanded to IP lists."""
    raw = read_json(company_state_path(company), {}) or {}
    if not isinstance(raw, dict):
        raw = {}
    assets = raw.get("network_assets", [])
    dismissed = raw.get("dismissed", {})
    if not isinstance(assets, list):
        assets = []
    if not isinstance(dismissed, dict):
        dismissed = {}
    parent = raw.get("parent")
    if parent is not None and not OK_C.fullmatch(str(parent)):
        parent = None
    return {
        "parent": parent,
        "tier": max(1, min(20, as_int(raw.get("tier"), 1))),
        "network_assets": [item for item in assets if isinstance(item, dict)][:COMPANY_STATE_LIMIT],
        "dismissed": {
            "domain": dict(dismissed.get("domain", {})) if isinstance(dismissed.get("domain"), dict) else {},
            "network": dict(dismissed.get("network", {})) if isinstance(dismissed.get("network"), dict) else {},
        },
    }


def company_family(company):
    """Return the selected company, its ancestors, and descendants without cycles."""
    names = set()
    root = P(BASE, "result")
    try:
        names.update(name for name in os.listdir(root)
                     if OK_C.fullmatch(name) and os.path.isdir(P(root, name)))
    except OSError:
        pass
    try:
        names.update(os.path.splitext(name)[0] for name in os.listdir(P(BASE, "company_state"))
                     if name.endswith(".json") and OK_C.fullmatch(os.path.splitext(name)[0]))
    except OSError:
        pass
    names.add(company)
    parents = {name: load_company_state(name).get("parent") for name in names}
    result, queue = set(), [company]
    while queue:
        current = queue.pop(0)
        if current in result or current not in names:
            continue
        result.add(current)
        parent = parents.get(current)
        if parent:
            queue.append(parent)
        queue.extend(name for name, value in parents.items() if value == current)
    return sorted(result)


def target_config(company, scope_dir):
    raw = read_json(P(rdir(company, scope_dir), "config.json"), {}) or {}
    selected = [name for name in WORDLIST_NAMES if name in raw.get("wordlists", [])]
    raw["wordlists"] = selected
    return raw


def save_target_config(company, scope_dir, wordlists):
    if not isinstance(wordlists, list):
        wordlists = []
    selected = [name for name in WORDLIST_NAMES if name in wordlists]
    cfg = target_config(company, scope_dir)
    cfg["wordlists"] = selected
    cfg["enable_permutations"] = bool(selected)
    write_json(P(rdir(company, scope_dir), "config.json"), cfg)
    return selected


def save_company_state(company, state):
    with _COMPANY_STATE_LOCK:
        write_json(company_state_path(company), state)


def _asset_id(kind, value):
    return hashlib.sha256((kind + "\0" + value).encode("utf-8")).hexdigest()[:24]


def parse_network_asset(raw):
    """Validate and canonicalize one IP/CIDR/ASN without materializing its members."""
    value = str(raw or "").strip()
    match = re.fullmatch(r"(?i)AS(0*[1-9][0-9]{0,9})", value)
    if match:
        number = int(match.group(1))
        if number > 4294967295:
            raise ValueError("ASN is outside the valid 32-bit range")
        canonical = "AS" + str(number)
        return {"id": _asset_id("ASN", canonical), "type": "ASN", "value": canonical,
                "ip_count": None, "too_large": True}
    try:
        address = ipaddress.ip_address(value)
        canonical = str(address)
        return {"id": _asset_id("IP", canonical), "type": "IP", "value": canonical,
                "ip_count": 1, "too_large": False}
    except ValueError:
        pass
    try:
        network = ipaddress.ip_network(value, strict=False)
    except ValueError as exc:
        raise ValueError("Enter one valid IPv4, IPv6, CIDR, or ASN") from exc
    canonical = str(network)
    count = int(network.num_addresses)
    threshold = NETWORK_LARGE_V4 if network.version == 4 else NETWORK_LARGE_V6
    return {"id": _asset_id("CIDR", canonical), "type": "CIDR", "value": canonical,
            "ip_count": count, "too_large": count > threshold}


def add_network_asset(company, raw, source="manual"):
    parsed = parse_network_asset(raw)
    now = int(time.time())
    with _COMPANY_STATE_LOCK:
        state = load_company_state(company)
        for item in state["network_assets"]:
            if item.get("id") == parsed["id"]:
                return item, False
        if len(state["network_assets"]) >= COMPANY_STATE_LIMIT:
            raise ValueError("Company network asset limit reached")
        parsed.update({"source": str(source or "manual")[:40], "created": now, "last_seen": now,
                       "status": "review" if parsed["too_large"] else "queued", "discovered_ips": []})
        state["network_assets"].append(parsed)
        save_company_state(company, state)
    threading.Thread(target=discover_network_asset, args=(company, parsed["id"]), daemon=True).start()
    return parsed, True


def _family_known_ips(company):
    found = set()
    for member in company_family(company):
        for target_company, scope_dir in each_target():
            if target_company == member:
                for value in bounded_lines(P(rdir(member, scope_dir), "ips.txt"), 100000):
                    try: found.add(str(ipaddress.ip_address(value)))
                    except ValueError: pass
    return found


def discover_network_asset(company, asset_id):
    """Bounded ASN/CIDR attribution: retain only IPs already observed in the company family."""
    with _NETWORK_DISCOVERY_SLOTS:
        state = load_company_state(company)
        item = next((x for x in state["network_assets"] if x.get("id") == asset_id), None)
        if not item:
            return
        networks, error = [], ""
        try:
            if item.get("type") == "ASN":
                proc = subprocess.run(["asnmap", "-a", item["value"], "-json", "-silent", "-t", "2"],
                                      capture_output=True, text=True, timeout=180, check=False)
                for raw in proc.stdout.splitlines()[:10000]:
                    row = json.loads(raw)
                    for value in row.get("as_range", []):
                        try: networks.append(ipaddress.ip_network(value, strict=False))
                        except ValueError: pass
                if proc.returncode and not networks: error = "asnmap failed or is not installed"
            elif item.get("type") == "CIDR":
                # mapcidr validates/normalizes the prefix without expanding a large network.
                proc = subprocess.run(["mapcidr", "-cl", item["value"], "-aggregate", "-silent"],
                                      capture_output=True, text=True, timeout=30, check=False)
                values = proc.stdout.splitlines() if proc.returncode == 0 else [item["value"]]
                networks = [ipaddress.ip_network(value.strip(), strict=False) for value in values[:100] if value.strip()]
            else:
                ip = ipaddress.ip_address(item["value"])
                networks = [ipaddress.ip_network(f"{ip}/{ip.max_prefixlen}")]
            related = sorted(ip for ip in _family_known_ips(company)
                             if any(ipaddress.ip_address(ip) in network for network in networks))
            status = "verified" if related else "no-related-observation"
        except (OSError, ValueError, subprocess.TimeoutExpired, json.JSONDecodeError) as exc:
            related, status, error = [], "error", str(exc)[:300]
        with _COMPANY_STATE_LOCK:
            state = load_company_state(company)
            current = next((x for x in state["network_assets"] if x.get("id") == asset_id), None)
            if current:
                current.update({"status": status, "discovered_ips": related[:5000],
                                "discovered_at": int(time.time()), "error": error})
                save_company_state(company, state)


def delete_network_asset(company, asset_id):
    with _COMPANY_STATE_LOCK:
        state = load_company_state(company)
        before = len(state["network_assets"])
        state["network_assets"] = [item for item in state["network_assets"] if item.get("id") != asset_id]
        if len(state["network_assets"]) == before:
            return False
        save_company_state(company, state)
    return True


def add_stopped_target(company, scope):
    parsed = parse_scope(scope)
    if not parsed or not OK_C.fullmatch(company):
        raise ValueError("Invalid company or domain")
    scope_dir = parsed["scope"].replace("*", "WILDCARD")
    target = rdir(company, scope_dir)
    os.makedirs(target, exist_ok=True)
    scope_path = P(target, "scope.txt")
    if not os.path.isfile(scope_path):
        with open(scope_path, "w", encoding="utf-8") as stream:
            stream.write(parsed["scope"] + "\n")
    return scope_dir


def _import_values(payload):
    """Extract bounded HackerOne-style asset identifiers or one-value-per-line input."""
    text = str(payload or "")
    values = []
    try:
        decoded = json.loads(text)
    except (ValueError, TypeError):
        decoded = None
    if decoded is not None:
        stack = [decoded]
        visited = 0
        while stack and len(values) < IMPORT_ITEM_LIMIT and visited < 10000:
            current = stack.pop()
            visited += 1
            if isinstance(current, dict):
                candidate = current.get("asset_identifier") or current.get("identifier")
                if isinstance(candidate, str):
                    values.append(candidate.strip())
                stack.extend(list(current.values())[:1000])
            elif isinstance(current, list):
                stack.extend(current[:IMPORT_ITEM_LIMIT])
            elif isinstance(current, str):
                values.append(current.strip())
    else:
        values = [line.strip() for line in text.splitlines()]
    result = []
    seen = set()
    for value in values:
        value = value.split(",", 1)[0].strip()
        if value and value not in seen:
            seen.add(value)
            result.append(value)
        if len(result) >= IMPORT_ITEM_LIMIT:
            break
    return result


def import_company_assets(company, payload, source="bulk"):
    if not OK_C.fullmatch(company) or not os.path.isdir(P(BASE, "result", company)):
        raise ValueError("Company not found")
    report = {"domains": 0, "network_assets": 0, "duplicates": 0, "invalid": 0, "limited": False}
    values = _import_values(payload)
    report["limited"] = len(values) >= IMPORT_ITEM_LIMIT
    for value in values:
        try:
            parsed = parse_network_asset(value)
        except ValueError:
            parsed = None
        if parsed:
            _, created = add_network_asset(company, value, source)
            report["network_assets" if created else "duplicates"] += 1
            continue
        parsed_scope = parse_scope(value)
        if parsed_scope:
            scope = parsed_scope["scope"]
            scope_dir = scope.replace("*", "WILDCARD")
            existed = os.path.isdir(rdir(company, scope_dir))
            add_stopped_target(company, scope)
            report["duplicates" if existed else "domains"] += 1
        else:
            report["invalid"] += 1
    return report


def load_state():
    state = read_json(STATE_F, {}) or {}
    if not isinstance(state, dict):
        state = {}
    for name in ("resolved", "first_seen", "prefs"):
        if not isinstance(state.get(name, {}), dict):
            state[name] = {}
    state.setdefault("resolved", {})
    state.setdefault("first_seen", {})
    defaults = {t: {"sev": "MEDIUM", "enabled": True} for t in SIG_TYPES}
    existing_prefs = state.get("prefs", {})
    state["prefs"] = {typ: existing_prefs.get(typ, dict(defaults[typ])) for typ in SIG_TYPES}
    for typ in SIG_TYPES:
        if not isinstance(state["prefs"].get(typ), dict):
            state["prefs"][typ] = dict(defaults[typ])
    return state


def rdir(company, scope_dir):
    return P(BASE, "result", company, scope_dir)


def archives(company, scope_dir):
    root = P(BASE, "archive", company, scope_dir)
    if not os.path.isdir(root):
        return []
    return sorted(P(root, name) for name in os.listdir(root) if os.path.isdir(P(root, name)))


def normalize_scope_input(scope):
    """Normalize common scope spellings to the engine's canonical domain form."""
    value = str(scope or "").strip().lower().strip("'\"")
    value = value.replace("。", ".").replace("．", ".").replace("｡", ".")
    if "://" in value:
        value = value.split("://", 1)[1]
    value = value.removeprefix("//").split("/", 1)[0].split("?", 1)[0].split("#", 1)[0]
    if "@" in value:
        raise ValueError("Credentials are not valid in a scope")
    if re.search(r":[0-9]{1,5}$", value) and value.count(":") == 1:
        value = value.rsplit(":", 1)[0]
    value = value.strip().rstrip(".")
    if value.startswith("."):
        value = "*" + value
    # Common shorthand: *asana.biz means every subdomain of asana.biz.
    if value.startswith("*") and not value.startswith("*.") and "." in value[1:]:
        value = "*." + value[1:]
    return value


@functools.lru_cache(maxsize=256)
def scope_regex(scope):
    """Compile a label-aware scope expression; * matches one DNS label."""
    scope = normalize_scope_input(scope)
    if not scope or len(scope) > 253 or scope.startswith(".") or scope.endswith(".") or ".." in scope:
        raise ValueError("Invalid scope")
    parts = scope.split(".")
    if len(parts) < 2:
        raise ValueError("Scope must contain a domain suffix")
    out = []
    for label in parts:
        if label == "*":
            out.append(r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)*[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
        elif len(label) <= 63 and OK_SCOPE_LABEL.fullmatch(label):
            out.append(re.escape(label))
        else:
            raise ValueError("Invalid scope label")
    return re.compile(r"^" + r"\.".join(out) + r"$", re.I)


def parse_scope(scope):
    try:
        normalized = normalize_scope_input(scope)
        scope_regex(normalized)
        return {"scope": normalized}
    except ValueError:
        return None


def scope_matches(scope, host):
    try:
        host = (host or "").strip().lower().rstrip(".")
        return bool(host and scope_regex(scope).fullmatch(host))
    except ValueError:
        return False


def normalize_http_url(raw, expected_host=None):
    """Normalize a crawl URL and remove default :80 / :443 ports."""
    try:
        u = urlparse(str(raw).strip())
        host = (u.hostname or "").lower().rstrip(".")
        if not host or u.scheme.lower() not in ("http", "https"):
            return None
        if expected_host and host != expected_host.lower().rstrip("."):
            return None
        port = u.port
        if (u.scheme.lower() == "http" and port == 80) or (u.scheme.lower() == "https" and port == 443):
            netloc = host
        elif port:
            netloc = f"{host}:{port}"
        else:
            netloc = u.netloc
        path = u.path or "/"
        return urlunparse((u.scheme.lower(), netloc, path, "", u.query, ""))
    except (ValueError, TypeError):
        return None


def _read_httpx_records(path):
    """Read either JSON-array output or legacy JSONL output."""
    if not os.path.isfile(path):
        return []
    try:
        with open(path, encoding="utf-8", errors="ignore") as f:
            raw = f.read()
        data = json.loads(raw)
        if isinstance(data, list):
            return [x for x in data if isinstance(x, dict)]
        if isinstance(data, dict):
            return [data]
    except (OSError, ValueError):
        pass
    result = []
    for raw_line in lines(path):
        try:
            item = json.loads(raw_line)
            if isinstance(item, dict):
                result.append(item)
        except ValueError:
            continue
    return result


def as_int(value, default=0):
    try:
        return int(value)
    except (TypeError, ValueError, OverflowError):
        return default


def service_url(raw, expected_host=None):
    """A service is an origin, independent of redirect paths and default ports."""
    try:
        u = urlparse(str(raw).strip())
        if u.username is not None or u.password is not None:
            return None
        host = (u.hostname or "").lower().rstrip(".")
        if not host or u.scheme.lower() not in ("http", "https"):
            return None
        if expected_host and host != expected_host.lower().rstrip("."):
            return None
        port = u.port
        if port is not None and not 1 <= port <= 65535:
            return None
        netloc = host
        if port and port != (443 if u.scheme.lower() == "https" else 80):
            netloc += f":{port}"
        return urlunparse((u.scheme.lower(), netloc, "/", "", "", ""))
    except (ValueError, TypeError):
        return None


def normalize_host_record(record, company, scope_dir, scope, keep_payload=True):
    if not isinstance(record, dict):
        return None
    try:
        raw_url = str(record.get("url") or "").strip()
        parsed = urlparse(raw_url)
        raw_input = str(record.get("input") or "").strip().lower().rstrip(".")
        if raw_input and ("://" in raw_input or ":" in raw_input):
            input_url = urlparse(raw_input if "://" in raw_input else "//" + raw_input)
            host = input_url.hostname or ""
        else:
            host = raw_input or (parsed.hostname or "").lower().rstrip(".")
        if not scope_matches(scope, host):
            return None
        port = as_int(record.get("port"))
        if not port and parsed.hostname == host:
            port = parsed.port or 0
        if port and not 1 <= port <= 65535:
            return None
        scheme = str(record.get("scheme") or parsed.scheme or "").lower()
        if scheme not in ("http", "https"):
            scheme = "https" if port in (443, 8443, 9443) else "http"
        port = port or (443 if scheme == "https" else 80)
        canonical = service_url(f"{scheme}://{host}:{port}", host)
        if not canonical:
            return None
    except (ValueError, TypeError):
        return None
    tech = record.get("tech") or []
    if not isinstance(tech, list):
        tech = [str(tech)]
    response_captured = record.get("response_captured") is True
    headers, body, raw_body = None, None, None
    if keep_payload:
        raw_headers = record.get("headers", record.get("header"))
        if raw_headers is None and response_captured:
            raw_headers = {}
        if isinstance(raw_headers, dict):
            headers = {str(k)[:256]: str(v)[:4096] for k, v in list(raw_headers.items())[:200]}
        raw_body = record.get("body")
        if raw_body is None and response_captured:
            raw_body = ""
        if raw_body is not None:
            raw_body = str(raw_body)
        body = raw_body[:16384] if raw_body is not None else None
    cdn = str(record.get("cdn_name") or "") or cdn_of(tech)
    return {
        "url": canonical, "host": host, "domain": scope_dir, "company": company,
        "port": str(port), "scheme": scheme,
        "status": as_int(record.get("status_code", record.get("status"))),
        "title": str(record.get("title") or "")[:200],
        "server": str(record.get("webserver") or record.get("server") or ""),
        "tech": [str(x) for x in tech], "cdn": cdn,
        "ip": str(record.get("host_ip") or record.get("ip") or ""),
        "content_length": as_int(record.get("content_length")) if record.get("content_length") is not None else None,
        "headers": headers, "body": body,
        "body_truncated": bool(record.get("body_truncated")) or (raw_body is not None and len(raw_body) > 16384),
        "scanned_at": max(0, as_int(record.get("scanned_at"))),
        "first_seen": max(0, as_int(record.get("first_seen"))),
        "last_seen": max(0, as_int(record.get("last_seen"))),
        "live": record.get("live") if isinstance(record.get("live"), bool) else None,
    }



def pid_of(company, scope_dir):
    """PID detection through pid file, status file and a strict pgrep fallback."""
    target_scope = scope_dir.replace("WILDCARD", "*")
    pid_file = P(rdir(company, scope_dir), "engine.pid")
    candidates = []
    try:
        candidates.append(int(open(pid_file, encoding="utf-8").read().strip()))
    except (OSError, ValueError):
        pass
    status = read_json(P(rdir(company, scope_dir), "status.json"), {}) or {}
    try:
        candidates.append(int(status.get("pid") or 0))
    except (TypeError, ValueError):
        pass

    for pid in candidates:
        if pid <= 0 or not os.path.exists(f"/proc/{pid}"):
            continue
        try:
            cmd = open(f"/proc/{pid}/cmdline", "rb").read().decode(errors="ignore")
            if "recon_engine" in cmd and company in cmd and target_scope in cmd:
                return pid
        except OSError:
            continue

    for pid, parts in _engine_cmdlines():
        if len(parts) >= 3 and parts[1] == company and parts[2] == target_scope:
            return pid
    return 0


_PG = {"t": 0.0, "v": []}


def _engine_cmdlines():
    """One shared pgrep per 3 seconds instead of one subprocess per target per request."""
    now = time.time()
    if now - _PG["t"] < 3:
        return _PG["v"]
    found = []
    try:
        out = subprocess.check_output(["pgrep", "-f", "recon_engine"], stderr=subprocess.DEVNULL, timeout=2).decode()
        for raw in out.splitlines():
            try:
                pid = int(raw.strip())
                cmd = open(f"/proc/{pid}/cmdline", "rb").read().decode(errors="ignore")
                found.append((pid, cmd.split("\0")))
            except (OSError, ValueError):
                continue
    except Exception:
        pass
    _PG["t"], _PG["v"] = now, found
    return found


def status_of(company, scope_dir):
    s = read_json(P(rdir(company, scope_dir), "status.json"), {}) or {}
    running = bool(pid_of(company, scope_dir))
    s["running"] = running
    if not running and s.get("state") in ("running", "queued", "sleeping", "starting"):
        s["state"] = "stopped"
    elif running and s.get("state") in (None, "", "idle"):
        s["state"] = "running"
    return s


def tail_events(company, scope_dir, n=500):
    path = P(rdir(company, scope_dir), "events.jsonl")
    try:
        with open(path, "rb") as f:
            f.seek(0, os.SEEK_END)
            f.seek(max(0, f.tell() - 600000))
            raw = f.read().decode("utf-8", errors="ignore").splitlines()
    except OSError:
        return []
    out = []
    for line in raw[-n:]:
        try:
            item = json.loads(line)
            if isinstance(item, dict):
                out.append(item)
        except ValueError:
            pass
    return out


def each_target():
    root = P(BASE, "result")
    if not os.path.isdir(root):
        return
    for company in sorted(os.listdir(root)):
        cp = P(root, company)
        if not os.path.isdir(cp) or not OK_C.fullmatch(company):
            continue
        for scope_dir in sorted(os.listdir(cp)):
            sp = P(cp, scope_dir)
            if os.path.isdir(sp) and OK_DIR.fullmatch(scope_dir):
                yield company, scope_dir


def target_scope(company, scope_dir):
    saved = lines(P(rdir(company, scope_dir), "scope.txt"))
    raw = saved[0] if saved else scope_dir.replace("WILDCARD", "*")
    parsed = parse_scope(raw)
    return parsed["scope"] if parsed else str(raw).lower()


def targets():
    out = []
    for company, scope_dir in each_target():
        s = status_of(company, scope_dir)
        b = rdir(company, scope_dir)
        dns_only = read_json(P(b, "dns_only_stats.json"), {})
        if not isinstance(dns_only, dict):
            dns_only = {}
        summary = read_json(P(b, "http_summary.json"), {})
        if not isinstance(summary, dict):
            summary = {}
        service_host_count = (max(0, as_int(summary.get("subdomains"))) if "subdomains" in summary
                              else _http_counts(company, scope_dir)[0])
        out.append({
            "company": company,
            "domain": scope_dir,
            "scope": target_scope(company, scope_dir),
            "subs": service_host_count,
            "dns_only": max(0, as_int(dns_only.get("total_observations"))),
            "dns_only_last": max(0, as_int(dns_only.get("last_cycle_count"))),
            "ips": count_lines(P(b, "ips.txt")),
            "created": mtime(P(b, "scope.txt")) or mtime(b),
            "running": s["running"],
            "state": s.get("state", "idle"),
            "cycle": as_int(s.get("cycle")),
            "wordlist": s.get("wordlist") or "",
            "wordlists": target_config(company, scope_dir).get("wordlists", []),
        })
    return out


def companies(basic=False):
    root = P(BASE, "result")
    if not os.path.isdir(root):
        return []
    target_list = targets()
    out = []
    for company in sorted(os.listdir(root)):
        if not os.path.isdir(P(root, company)) or not OK_C.fullmatch(company):
            continue
        own = [x for x in target_list if x["company"] == company]
        state = load_company_state(company)
        out.append({
            "company": company,
            "parent": state.get("parent"),
            "tier": state.get("tier", 1),
            "domains": len(own),
            "subs": sum(x["subs"] for x in own),
            "dns_only": sum(x.get("dns_only", 0) for x in own),
            "ips": sum(x["ips"] for x in own),
            "created": mtime(P(root, company)),
        })
    return out


def _company_targets(company):
    if not OK_C.fullmatch(company) or not os.path.isdir(P(BASE, "result", company)):
        raise KeyError("Company not found")
    return [(scope_dir, target_scope(company, scope_dir)) for target_company, scope_dir in each_target()
            if target_company == company]


def company_domain_rows(company):
    rows = []
    for scope_dir, scope in _company_targets(company):
        base = rdir(company, scope_dir)
        summary = read_json(P(base, "http_summary.json"), {})
        if not isinstance(summary, dict):
            summary = {}
        raw_statuses = summary.get("statuses", {})
        statuses = {key: max(0, as_int(raw_statuses.get(key))) if isinstance(raw_statuses, dict) else 0
                    for key in ("2xx", "3xx", "4xx", "5xx")}
        if "subdomains" in summary and "services" in summary:
            subdomains = max(0, as_int(summary.get("subdomains")))
            services = max(0, as_int(summary.get("services")))
        else:
            subdomains, services = _http_counts(company, scope_dir)
        stats = read_json(P(rdir(company, scope_dir), "dns_only_stats.json"), {})
        if not isinstance(stats, dict):
            stats = {}
        rows.append({"domain": scope_dir, "scope": scope, "subdomains": subdomains,
                     "services": services, "statuses": statuses,
                     "dns_only": max(0, as_int(stats.get("total_observations"))),
                     "last_activity": max(as_int(summary.get("last_activity")), *(mtime(P(base, name)) for name in
                                          ("httpx_results.json", "httpx_results_all.json", "status.json", "scope.txt"))),
                     "running": bool(pid_of(company, scope_dir)),
                     "wordlists": target_config(company, scope_dir).get("wordlists", [])})
    rows.sort(key=lambda item: item["scope"])
    return rows


def company_overview(company, domains=None):
    domains = company_domain_rows(company) if domains is None else domains
    state = load_company_state(company)
    return {"company": company, "domains": len(domains),
            "subdomains": sum(item["subdomains"] for item in domains),
            "services": sum(item["services"] for item in domains),
            "ips": sum(count_lines(P(rdir(company, item["domain"]), "ips.txt")) for item in domains),
            "dns_only": sum(item["dns_only"] for item in domains),
            "network_assets": len(state["network_assets"]),
            "last_activity": max((item["last_activity"] for item in domains), default=0)}


def company_recommendations(company, kind):
    state = load_company_state(company)
    dismissed = state["dismissed"].get(kind, {})
    if kind == "network":
        accepted = {item.get("value") for item in state["network_assets"]}
        counts, last_seen = Counter(), {}
        examined = 0
        for scope_dir, _ in _company_targets(company):
            path = P(rdir(company, scope_dir), "cidrs.txt")
            for value in bounded_lines(path, 5000 - examined):
                examined += 1
                try:
                    parsed = parse_network_asset(value)
                except ValueError:
                    continue
                canonical = parsed["value"]
                if canonical in accepted:
                    continue
                counts[canonical] += 1
                last_seen[canonical] = max(last_seen.get(canonical, 0), mtime(path))
        result = []
        for value, matches in counts.most_common(250):
            rec_id = _asset_id("network", value)
            if rec_id in dismissed:
                continue
            parsed = parse_network_asset(value)
            result.append({"id": rec_id, "kind": "network", "type": parsed["type"], "value": value,
                           "matches": matches, "last_seen": last_seen.get(value, 0),
                           "ip_count": parsed["ip_count"], "too_large": parsed["too_large"], "origin": "discovered"})
        return result

    known = {scope.lstrip("*.") for _, scope in _company_targets(company)}
    counts, last_seen = Counter(), {}
    examined = 0
    for scope_dir, scope in _company_targets(company):
        base = scope.lstrip("*.")
        host_path = P(rdir(company, scope_dir), "all_subdomains.txt")
        for host in bounded_lines(host_path, RECOMMENDATION_HOST_LIMIT - examined):
            examined += 1
            host = str(host or "").lower().rstrip(".")
            if not host.endswith("." + base):
                continue
            labels = host.split(".")
            base_labels = base.split(".")
            extra = len(labels) - len(base_labels)
            for cut in range(1, min(extra, 3)):
                candidate = ".".join(labels[cut:])
                if candidate not in known:
                    counts[candidate] += 1
                    last_seen[candidate] = max(last_seen.get(candidate, 0), mtime(host_path))
    result = []
    for value, matches in counts.most_common(250):
        if matches < 2:
            continue
        rec_id = _asset_id("domain", value)
        if rec_id in dismissed:
            continue
        result.append({"id": rec_id, "kind": "domain", "type": "Promote to Domain", "value": value,
                       "matches": matches, "last_seen": last_seen.get(value, 0)})
    return result


def company_view(company, tab="overview", kind="domain", q="", offset=0, limit=COMPANY_PAGE_SIZE):
    _company_targets(company)  # validate once; light for non-overview lazy sections
    result = {"overview": {}, "items": []}
    if tab in ("overview", "domains"):
        domains = company_domain_rows(company)
        result["overview"] = company_overview(company, domains)
        items = domains
    elif tab == "assets":
        items = list(load_company_state(company)["network_assets"])
        items.sort(key=lambda item: (-as_int(item.get("created")), str(item.get("value", ""))))
    elif tab == "recommendations":
        kind = "network" if kind == "network" else "domain"
        items = company_recommendations(company, kind)
    else:
        return result
    query = str(q or "").strip().lower()[:200]
    if query:
        items = [item for item in items if query in json.dumps(item, ensure_ascii=False).lower()]
    result["items"], result["page"] = _page(items, offset, limit)
    return result


def recommendation_action(company, kind, rec_id, action):
    kind = "network" if kind == "network" else "domain"
    candidates = company_recommendations(company, kind)
    selected = next((item for item in candidates if item.get("id") == rec_id), None)
    if selected is None:
        raise KeyError("Recommendation not found or already handled")
    if action == "accept":
        if kind == "network":
            add_network_asset(company, selected["value"], "recommendation")
        else:
            add_stopped_target(company, "*." + selected["value"].lstrip("*."))
        return "Recommendation accepted"
    if action != "dismiss":
        raise ValueError("Invalid recommendation action")
    with _COMPANY_STATE_LOCK:
        state = load_company_state(company)
        state["dismissed"][kind][rec_id] = int(time.time())
        if len(state["dismissed"][kind]) > 2000:
            oldest = sorted(state["dismissed"][kind], key=state["dismissed"][kind].get)[:-2000]
            for item in oldest:
                state["dismissed"][kind].pop(item, None)
        save_company_state(company, state)
    return "Recommendation dismissed"


def recommendation_action_many(company, kind, rec_ids, action):
    """Handle only explicitly loaded recommendation IDs with one state write."""
    kind = "network" if kind == "network" else "domain"
    if action not in ("accept", "dismiss"):
        raise ValueError("Invalid recommendation action")
    if not isinstance(rec_ids, list):
        raise ValueError("Recommendation IDs must be a list")
    wanted = {str(value) for value in rec_ids[:250] if isinstance(value, str)}
    candidates = [item for item in company_recommendations(company, kind) if item.get("id") in wanted]
    if not candidates:
        return "No loaded recommendations to handle"
    now = int(time.time())
    if action == "dismiss":
        with _COMPANY_STATE_LOCK:
            state = load_company_state(company)
            for item in candidates:
                state["dismissed"][kind][item["id"]] = now
            if len(state["dismissed"][kind]) > 2000:
                oldest = sorted(state["dismissed"][kind], key=state["dismissed"][kind].get)[:-2000]
                for item in oldest:
                    state["dismissed"][kind].pop(item, None)
            save_company_state(company, state)
        return f"{len(candidates)} loaded recommendations dismissed"
    if kind == "domain":
        for item in candidates:
            add_stopped_target(company, "*." + item["value"].lstrip("*."))
        return f"{len(candidates)} loaded domain recommendations accepted as stopped wildcard scopes"
    with _COMPANY_STATE_LOCK:
        state = load_company_state(company)
        existing = {item.get("id") for item in state["network_assets"]}
        added = 0
        for candidate in candidates:
            parsed = parse_network_asset(candidate["value"])
            if parsed["id"] in existing:
                continue
            if len(state["network_assets"]) >= COMPANY_STATE_LIMIT:
                break
            parsed.update({"source": "recommendation", "created": now, "last_seen": now,
                           "status": "review" if parsed["too_large"] else "active"})
            state["network_assets"].append(parsed)
            existing.add(parsed["id"])
            added += 1
        if added:
            save_company_state(company, state)
    return f"{added} loaded network recommendations accepted"


def scan_status():
    out = []
    for company, scope_dir in each_target():
        s = status_of(company, scope_dir)
        cidr_path = P(rdir(company, scope_dir), "cidrs.txt")
        s.update({
            "company": company,
            "domain": scope_dir,
            "scope": target_scope(company, scope_dir),
            "cidrs": bounded_lines(cidr_path, 250),
            "cidrs_total": count_lines(cidr_path),
            "wordlists": target_config(company, scope_dir).get("wordlists", []),
            "network_assets": load_company_state(company).get("network_assets", []),
        })
        out.append(s)
    return out


def cdn_of(tech):
    t = " ".join(str(x) for x in tech).lower()
    for key, value in (("cloudflare", "cloudflare"), ("cloudfront", "cloudfront"), ("akamai", "akamai"),
                       ("fastly", "fastly"), ("amazon", "aws"), ("azure", "azure"), ("google cloud", "gcp")):
        if key in t:
            return value
    return "-"


def run_timestamp(run):
    try:
        return int(time.mktime(time.strptime(run, "%Y-%m-%d_%H-%M-%S")))
    except (ValueError, TypeError, OverflowError):
        return 0


def cycle_dirs(root):
    if not os.path.isdir(root):
        return []
    return [(name, P(root, name)) for name in sorted(os.listdir(root))
            if os.path.isdir(P(root, name)) and re.fullmatch(r"[A-Za-z0-9_.-]+", name)]


def decorate_events(company, scope_dir):
    state = load_state()
    scope = target_scope(company, scope_dir)
    ranks = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
    result = []
    for raw in tail_events(company, scope_dir, 500):
        event = dict(raw)
        event["domain"], event["company"] = scope_dir, company
        event["ts"] = as_int(event.get("ts"))
        event["id"] = f'{company}|{scope_dir}|{event.get("ts")}|{event.get("type")}|{event.get("target")}'
        event["resolved"] = event["id"] in state["resolved"]
        key = str(event.get("type") or "")
        if key not in SIG_TYPES:
            continue
        pref = state["prefs"].get(key, {"enabled": True, "sev": "MEDIUM"})
        sev = str(event.get("sev") or "MEDIUM").upper()
        event["sev"] = sev
        event["muted"] = not pref.get("enabled", True) or ranks.get(sev, 2) > ranks.get(pref.get("sev", "MEDIUM"), 2)
        target = str(event.get("target") or "").strip()
        origin = service_url(target)
        try:
            host = (urlparse(origin).hostname if origin else target).lower().rstrip(".")
        except (ValueError, TypeError):
            host = ""
        event["host"] = host if scope_matches(scope, host) else ""
        event["service_url"] = origin if event["host"] else None
        result.append(event)
    result.sort(key=lambda x: x["ts"], reverse=True)
    return result


_INV = {}
_INV_LOCK = threading.RLock()
_CACHE_MAX = 8  # large targets hold hundreds of MB; keep only the most recently built ones


def _cache_put(cache, key, value, limit=_CACHE_MAX):
    cache.pop(key, None)
    cache[key] = value
    while len(cache) > limit:
        cache.pop(next(iter(cache)))


def _stat_sig(path):
    try:
        st = os.stat(path)
        return (path, st.st_mtime_ns, st.st_size)
    except OSError:
        return (path, None, None)


def _inventory_signature(company, scope_dir):
    """Cheap fingerprint of every file build_inventory reads (stat only, no parsing)."""
    base = rdir(company, scope_dir)
    files = [P(base, n) for n in ("httpx_results.json", "httpx_results_all.json", "assets.json", "dns.json",
                                  "all_subdomains.txt", "final_resolved_subdomains.txt", "events.jsonl", "scope.txt")]
    files.append(STATE_F)
    for path in archives(company, scope_dir):
        files.append(P(path, "httpx_results.json"))
    for sub, name in (("httpx_cycles", "httpx_results.json"), ("dns_cycles", "dns.json")):
        for _run, path in cycle_dirs(P(base, sub)):
            files.append(P(path, name))
    sig = tuple(_stat_sig(f) for f in files)
    newest = max((s[1] for s in sig if s[1]), default=0)
    return sig, newest


def build_inventory(company, scope_dir):
    """Cached wrapper: re-parse only when a source file changed (the engine rewrites them rarely)."""
    key = (BASE, company, scope_dir)
    sig, newest = _inventory_signature(company, scope_dir)
    hit = _INV.get(key)
    if hit and hit[0] == sig:
        return hit[1]
    with _INV_LOCK:  # concurrent requests wait here, then reuse the fresh result
        hit = _INV.get(key)
        if hit and hit[0] == sig:
            return hit[1]
        data = _build_inventory_uncached(company, scope_dir)
        # Files touched in the last 2s may still be mid-write / same-timestamp: do not trust the cache yet.
        if newest and time.time_ns() - newest > 2_000_000_000:
            _cache_put(_INV, key, (sig, data))
        else:
            _INV.pop(key, None)
        return data


def _build_inventory_uncached(company, scope_dir):
    """Build history from engine observations. Viewing the panel never writes data."""
    base = rdir(company, scope_dir)
    scope = target_scope(company, scope_dir)
    snapshots = {}
    http_runs = {}
    newest_payload = {}
    cycles = cycle_dirs(P(base, "httpx_cycles"))
    cycle_runs = {name for name, _ in cycles if os.path.isfile(P(_, "httpx_results.json"))}
    # The live cycle copy wins over a duplicate archive copy, so skip parsing the duplicate.
    candidates = [(os.path.basename(path), path) for path in archives(company, scope_dir)
                  if os.path.basename(path) not in cycle_runs]
    candidates += cycles
    for run, path in candidates:
        source = P(path, "httpx_results.json")
        if not os.path.isfile(source):
            continue
        rows = []
        for record in _read_httpx_records(source):
            h = normalize_host_record(record, company, scope_dir, scope)
            if h:
                h["scanned_at"] = h["scanned_at"] or run_timestamp(run)
                h["run"] = run
                # Response bodies/headers are only shown for the newest snapshot of a service;
                # dropping the rest keeps the cached inventory small.
                prev = newest_payload.get(h["url"])
                if prev is None or (h["scanned_at"], run) >= (prev["scanned_at"], prev["run"]):
                    if prev is not None:
                        prev["headers"] = prev["body"] = None
                    newest_payload[h["url"]] = h
                else:
                    h["headers"] = h["body"] = None
                rows.append(h)
        http_runs[run] = rows  # live cycle copy wins over duplicate archive copy
    for run in sorted(http_runs):
        for h in http_runs[run]:
            snapshots[(run, h["url"])] = h
    seen_observations = {(h["url"], h["scanned_at"]) for h in snapshots.values()}
    latest_rows = None
    current_path = P(base, "httpx_results.json")
    if os.path.isfile(current_path):
        latest_rows = []
        for record in _read_httpx_records(current_path):
            h = normalize_host_record(record, company, scope_dir, scope)
            if h:
                latest_rows.append(h)
                if h["scanned_at"] and (h["url"], h["scanned_at"]) not in seen_observations:
                    h["run"] = "latest"
                    snapshots[("latest", h["url"])] = h
                    seen_observations.add((h["url"], h["scanned_at"]))
    elif http_runs:
        latest_run = max(http_runs, key=lambda x: (run_timestamp(x), x))
        latest_rows = http_runs[latest_run]
    current = {}
    # Recover legacy inventories even if the cumulative file has not been created yet.
    for h in sorted(snapshots.values(), key=lambda x: (x["scanned_at"], x["run"])):
        current[h["url"]] = dict(h)
    for record in _read_httpx_records(P(base, "httpx_results_all.json")):
        h = normalize_host_record(record, company, scope_dir, scope)
        if h:
            previous = current.get(h["url"])
            if previous is None or h["scanned_at"] >= previous["scanned_at"]:
                current[h["url"]] = h
            elif h["first_seen"]:
                previous["first_seen"] = h["first_seen"]
                previous["last_seen"] = max(previous.get("last_seen", 0), h["last_seen"])
    for h in latest_rows or []:
        previous = current.get(h["url"])
        # Legacy current records lack timestamps; use the retained observation's
        # timestamp only when it is the same observed response.
        if previous:
            h["first_seen"] = h["first_seen"] or previous.get("first_seen", 0)
            h["last_seen"] = max(h["last_seen"], previous.get("last_seen", 0))
        if previous and not h["scanned_at"]:
            same = all(h.get(k) == previous.get(k) for k in ("status", "title", "ip", "content_length", "tech"))
            if same:
                h["scanned_at"] = previous["scanned_at"]
        if previous:
            first_times = [v for v in (h["first_seen"], previous["first_seen"]) if v > 0]
            h["first_seen"] = min(first_times) if first_times else 0
            h["last_seen"] = max(h["last_seen"], previous["last_seen"])
        current[h["url"]] = h
    live_urls = {h["url"] for h in latest_rows or [] if h["status"] > 0}
    history = {}
    for h in snapshots.values():
        history.setdefault(h["url"], []).append(h)
    hosts = []
    for url, h in sorted(current.items()):
        h = dict(h)
        retained = history.get(url, [])
        times = [s["scanned_at"] for s in retained if s["scanned_at"]]
        if h["scanned_at"]:
            times.append(h["scanned_at"])
        if h["first_seen"]:
            times.append(h["first_seen"])
        h["first_seen"] = min(times) if times else 0
        h["last_seen"] = max(times + [h["last_seen"]]) if times else h["last_seen"]
        h["live"] = url in live_urls if latest_rows is not None else None
        if not retained and h["scanned_at"]:
            history[url] = [dict(h)]
        hosts.append(h)
    for records in history.values():
        records.sort(key=lambda x: (x["scanned_at"], x.get("run", "")), reverse=True)

    dns_by_key = {}
    for run, path in cycle_dirs(P(base, "dns_cycles")):
        records = read_json(P(path, "dns.json"), [])
        if not isinstance(records, list):
            continue
        for raw in records:
            dns = normalize_dns_record(raw, scope, run)
            if dns:
                dns_by_key[(dns["run"], dns["host"])] = dns
    current_dns = read_json(P(base, "dns.json"))
    if isinstance(current_dns, list):
        for raw in current_dns:
            dns = normalize_dns_record(raw, scope, "latest")
            if dns:
                dns_by_key[(dns["run"], dns["host"])] = dns
    dns_history = {}
    for dns in dns_by_key.values():
        dns_history.setdefault(dns["host"], []).append(dns)
    for records in dns_history.values():
        records.sort(key=lambda x: (x["ts"], x["run"]), reverse=True)
    raw_assets = read_json(P(base, "assets.json"), {})
    if not isinstance(raw_assets, dict):
        raw_assets = {}
    names = set(dns_history)
    names.update(h["host"] for h in hosts)
    names.update(str(host).lower().rstrip(".") for host in raw_assets if scope_matches(scope, str(host)))
    names.update(host.lower().rstrip(".") for host in lines(P(base, "all_subdomains.txt")) if scope_matches(scope, host))
    names.update(host.lower().rstrip(".") for host in lines(P(base, "final_resolved_subdomains.txt")) if scope_matches(scope, host))
    events = decorate_events(company, scope_dir)
    subdomains = []
    assets = {}
    hosts_by_name, events_count_by_name = {}, {}
    for h in hosts:
        hosts_by_name.setdefault(h["host"], []).append(h)
    for event in events:
        events_count_by_name[event["host"]] = events_count_by_name.get(event["host"], 0) + 1
    for name in sorted(names):
        raw = raw_assets.get(name, {})
        if not isinstance(raw, dict):
            raw = {}
        services = hosts_by_name.get(name, [])
        dns = dns_history.get(name, [])
        observed = [h["first_seen"] for h in services if h["first_seen"]]
        observed += [d["ts"] for d in dns if d["ts"]]
        first_times = observed + [as_int(raw.get("first_seen"))]
        first = min((v for v in first_times if v > 0), default=0)
        last_times = [as_int(raw.get("last_seen"))]
        last_times += [h["last_seen"] for h in services if h["last_seen"]]
        last_times += [d["ts"] for d in dns if d["resolved"] and d["ts"]]
        last = max(last_times, default=0)
        resolved_times = [d["ts"] for d in dns if d["resolved"] and d["ts"]]
        resolved_times += [h["first_seen"] for h in services if h["first_seen"] and h["status"] > 0]
        resolved_times += [as_int(raw.get("first_resolved"))]
        first_resolved = min((v for v in resolved_times if v > 0), default=0)
        sources = []
        for source in raw.get("sources", []) if isinstance(raw.get("sources"), list) else []:
            if isinstance(source, dict) and source.get("name"):
                sources.append({"name": str(source["name"]), "first_seen": max(0, as_int(source.get("first_seen")))})
        lifecycle = {"first_seen": first, "last_seen": last, "first_resolved": first_resolved,
                     "ever_resolved": bool(raw.get("ever_resolved")) or first_resolved > 0 or bool(services)}
        asset = {"host": name, **lifecycle, "sources": sources,
                 "dns_live": dns[0]["resolved"] if dns else None,
                 "http_live": any(h["live"] is True for h in services) if latest_rows is not None else None,
                 "services": len(services), "signals": events_count_by_name.get(name, 0)}
        assets[name] = asset
        subdomains.append(asset)
    return {"scope": scope, "hosts": hosts, "history": history, "dns_history": dns_history,
            "assets": assets, "subdomains": subdomains, "events": events,
            "history_note": "History covers retained engine observations. Older scans may lack DNS, discovery sources, headers, body, or exact timestamps. Live badges describe the latest recorded scan."}


def normalize_dns_record(raw, scope, fallback_run):
    if not isinstance(raw, dict):
        return None
    host = str(raw.get("host") or "").lower().rstrip(".")
    if not scope_matches(scope, host):
        return None
    run = str(raw.get("run") or fallback_run)
    ips = raw.get("ips", [])
    if not isinstance(ips, list):
        ips = []
    # DNS answer ordering is irrelevant; avoid displaying rotation as a change.
    ips = sorted(set(str(ip) for ip in ips if isinstance(ip, str)))
    return {"host": host, "ts": max(0, as_int(raw.get("ts"))) or run_timestamp(run),
            "run": run, "resolved": bool(raw.get("resolved")), "ips": ips}


def validate_target(company, scope_dir):
    if not OK_C.fullmatch(company) or not OK_DIR.fullmatch(scope_dir) or scope_dir == "." or ".." in scope_dir:
        raise ValueError("Invalid company or scope")
    if not os.path.isdir(rdir(company, scope_dir)):
        raise KeyError("Target not found")


def build_subdomain(company, scope_dir, host):
    validate_target(company, scope_dir)
    host = str(host).strip().lower().rstrip(".")
    scope = target_scope(company, scope_dir)
    if not scope_matches(scope, host):
        raise ValueError("Host is outside this scope")
    data = build_inventory(company, scope_dir)
    asset = data["assets"].get(host)
    if asset is None:
        raise KeyError("Subdomain not found")
    services = [h for h in data["hosts"] if h["host"] == host]
    return {"company": company, "domain": scope_dir, "scope": scope, "host": host,
            "lifecycle": {k: asset[k] for k in ("first_seen", "last_seen", "first_resolved", "ever_resolved")},
            "sources": asset["sources"], "dns_live": asset["dns_live"], "http_live": asset["http_live"],
            "services": [summary_host(h) for h in services], "dns_history": data["dns_history"].get(host, []),
            "http_history": [{"service": summary_host(h), "snapshots": [summary_host(s) for s in data["history"].get(h["url"], [])]} for h in services],
            "events": [e for e in data["events"] if e["host"] == host], "history_note": data["history_note"]}


def build_service(company, scope_dir, url):
    validate_target(company, scope_dir)
    origin = service_url(url)
    if not origin or not scope_matches(target_scope(company, scope_dir), urlparse(origin).hostname):
        raise ValueError("Invalid or out-of-scope service URL")
    data = build_inventory(company, scope_dir)
    current = next((h for h in data["hosts"] if h["url"] == origin), None)
    if current is None:
        raise KeyError("Service not found")
    return {"company": company, "domain": scope_dir, "scope": data["scope"], "host": current["host"],
            "url": origin, "current": current, "live": current["live"],
            "snapshots": data["history"].get(origin, []),
            "events": [e for e in data["events"] if e["service_url"] == origin], "history_note": data["history_note"]}


def summary_host(host):
    """Keep captured response payloads on the service detail endpoint only."""
    return {key: value for key, value in host.items() if key not in ("headers", "body")}


_DOM = {}


def _domain_signature(company, scope_dir):
    sig, newest = _inventory_signature(company, scope_dir)
    base = rdir(company, scope_dir)
    files = [P(base, "ips.txt"), P(base, "cidrs.txt")]
    for path in archives(company, scope_dir):
        files += [P(path, n) for n in ("new_ips_diff.txt", "ips.txt", "url_httpx.txt")]
    extra = tuple(_stat_sig(f) for f in files)
    newest = max([newest] + [s[1] for s in extra if s[1]])
    return (sig, extra), newest


def build_domain(company, scope_dir):
    """Cached on file signatures; live engine status is always recomputed."""
    key = (BASE, company, scope_dir)
    sig, newest = _domain_signature(company, scope_dir)
    hit = _DOM.get(key)
    if not (hit and hit[0] == sig):
        with _INV_LOCK:
            hit = _DOM.get(key)
            if not (hit and hit[0] == sig):
                hit = (sig, _build_domain_uncached(company, scope_dir))
                if newest and time.time_ns() - newest > 2_000_000_000:
                    _cache_put(_DOM, key, hit)
                else:
                    _DOM.pop(key, None)
    out = dict(hit[1])
    out["status"] = status_of(company, scope_dir)
    return out


VIEW_LIMIT = 100
MAX_VIEW_OFFSET = 50000


def _page_args(offset=0, limit=VIEW_LIMIT):
    return min(MAX_VIEW_OFFSET, max(0, as_int(offset))), min(250, max(25, as_int(limit) or VIEW_LIMIT))


def _page(items, offset=0, limit=VIEW_LIMIT):
    offset, limit = _page_args(offset, limit)
    rows = items[offset:offset + limit]
    return rows, {"offset": offset, "limit": limit, "total": len(items),
                  "has_more": offset + len(rows) < len(items) and offset + len(rows) < MAX_VIEW_OFFSET}


def _service_subdomains(company, scope_dir):
    """Listing rows are derived only from retained HTTP services; DNS-only names never enter the view."""
    grouped = {}
    for host in _iter_target_hosts(company, scope_dir):
        name = host.get("host")
        if not name:
            continue
        row = grouped.setdefault(name, {"host": name, "first_seen": 0, "last_seen": 0,
                                        "dns_live": None, "http_live": False, "services": 0, "signals": 0})
        first = as_int(host.get("first_seen"))
        last = as_int(host.get("last_seen"))
        row["first_seen"] = min((v for v in (row["first_seen"], first) if v > 0), default=0)
        row["last_seen"] = max(row["last_seen"], last)
        row["http_live"] = row["http_live"] or host.get("live") is True
        row["services"] += 1
    return [grouped[name] for name in sorted(grouped)]


def _domain_metrics(company, scope_dir):
    validate_target(company, scope_dir)
    base = rdir(company, scope_dir)
    http_summary = read_json(P(base, "http_summary.json"), {})
    if not isinstance(http_summary, dict):
        http_summary = {}
    if "subdomains" in http_summary and "services" in http_summary:
        subdomains = max(0, as_int(http_summary.get("subdomains")))
        services = max(0, as_int(http_summary.get("services")))
    else:
        subdomains, services = _http_counts(company, scope_dir)
    stats = read_json(P(base, "dns_only_stats.json"), {})
    if not isinstance(stats, dict):
        stats = {}
    return {"domain": scope_dir, "scope": target_scope(company, scope_dir), "status": status_of(company, scope_dir),
            "all": subdomains, "urls": services, "ipcount": count_lines(P(base, "ips.txt")),
            "runs": len(archives(company, scope_dir)),
            "dns_only_total": max(0, as_int(stats.get("total_observations"))),
            "dns_only_last": max(0, as_int(stats.get("last_cycle_count")))}


def _target_hosts_page(company, scope_dir, offset=0, limit=VIEW_LIMIT):
    offset, limit = _page_args(offset, limit)
    rows, total = [], 0
    for item in _iter_target_hosts(company, scope_dir):
        if total >= offset and len(rows) < limit:
            rows.append(item)
        total += 1
    return rows, {"offset": offset, "limit": limit, "total": total,
                  "has_more": offset + len(rows) < total and offset + len(rows) < MAX_VIEW_OFFSET}


def domain_view(company, scope_dir, tab="overview", q="", offset=0, limit=VIEW_LIMIT):
    """Small, server-paginated domain response; heavy history is reserved for detail endpoints."""
    data = _domain_metrics(company, scope_dir)
    data.update(subdomains=[], hosts=[], events=[], ips=[])
    if tab == "subdomains":
        q = str(q or "").strip().lower()[:253]
        subs = _service_subdomains(company, scope_dir)
        matched = [s for s in subs if q in s["host"]] if q else subs
        data["subdomains"], data["page"] = _page(matched, offset, limit)
    elif tab == "hosts":
        data["hosts"], data["page"] = _target_hosts_page(company, scope_dir, offset, limit)
    elif tab == "signals":
        events = decorate_events(company, scope_dir)
        events.sort(key=lambda item: item.get("ts", 0), reverse=True)
        data["events"], data["page"] = _page(events, offset, limit)
    return data


def _build_domain_uncached(company, scope_dir):
    data = build_inventory(company, scope_dir)
    base = rdir(company, scope_dir)
    arch = archives(company, scope_dir)
    ips = cached_lines(P(base, "ips.txt"))
    first_i, hist, new_i = {}, [], set()
    for n, archive_dir in enumerate(arch):
        run_id = os.path.basename(archive_dir)
        new_ips = cached_lines(P(archive_dir, "new_ips_diff.txt"))
        total_ips = count_lines(P(archive_dir, "ips.txt"))
        baseline_like = total_ips > 0 and len(new_ips) >= total_ips
        for ip in new_ips:
            first_i.setdefault(ip, run_id)
        hist.append({"run": run_id, "urls": count_lines(P(archive_dir, "url_httpx.txt")), "ips": total_ips,
                     "new_ips": 0 if baseline_like else len(new_ips)})
        if n == len(arch) - 1:
            new_i = set() if baseline_like else set(new_ips)
    return {"domain": scope_dir, "scope": data["scope"], "status": status_of(company, scope_dir),
            "hosts": [summary_host(h) for h in data["hosts"]], "subdomains": data["subdomains"],
            "ips": [{"ip": ip, "first": first_i.get(ip, "-"), "new": ip in new_i} for ip in ips],
            "cidrs": lines(P(base, "cidrs.txt")), "js": [], "hist": hist, "events": data["events"],
            "all": len(data["subdomains"]), "urls": len(data["hosts"]), "ipcount": len(ips), "runs": len(arch),
            "history_note": data["history_note"]}


_GC = {"t": 0, "v": None}


_GL = threading.Lock()


def build_global():
    if _GC["v"] is not None and time.time() - _GC["t"] < 5:
        return _GC["v"]
    # One rebuild at a time: concurrent requests wait and reuse the fresh cache.
    with _GL:
        if _GC["v"] is not None and time.time() - _GC["t"] < 5:
            return _GC["v"]
        result = {"hosts": [], "events": []}
        for company, scope_dir in each_target():
            data = build_domain(company, scope_dir)
            result["hosts"].extend(data["hosts"])
            result["events"].extend(data["events"])
        result["events"].sort(key=lambda x: x.get("ts", 0), reverse=True)
        result["hosts"].sort(key=lambda x: (x.get("company", ""), x.get("host", ""), x.get("port", "")))
        _GC["t"], _GC["v"] = time.time(), result
        return result


_HOSTS = {}
_HOSTS_LOCK = threading.Lock()


def _hosts_fast(company, scope_dir):
    """Service rows from the engine's cumulative files only (O(current services), no history walk).

    Returns None when the files lack lifecycle data (legacy installs); the caller then uses the full inventory."""
    base = rdir(company, scope_dir)
    all_path, latest_path = P(base, "httpx_results_all.json"), P(base, "httpx_results.json")
    if not os.path.isfile(all_path):
        return None
    scope = target_scope(company, scope_dir)
    current = {}
    for record in _read_httpx_records(all_path):
        h = normalize_host_record(record, company, scope_dir, scope, keep_payload=False)
        if h:
            previous = current.get(h["url"])
            if previous is None or h["scanned_at"] >= previous["scanned_at"]:
                current[h["url"]] = h
            elif h["first_seen"]:
                previous["first_seen"] = h["first_seen"]
                previous["last_seen"] = max(previous.get("last_seen", 0), h["last_seen"])
    latest_rows = None
    if os.path.isfile(latest_path):
        latest_rows = []
        for record in _read_httpx_records(latest_path):
            h = normalize_host_record(record, company, scope_dir, scope, keep_payload=False)
            if h:
                latest_rows.append(h)
    for h in latest_rows or []:
        previous = current.get(h["url"])
        if previous:
            h["first_seen"] = min([v for v in (h["first_seen"], previous["first_seen"]) if v > 0], default=0)
            h["last_seen"] = max(h["last_seen"], previous["last_seen"])
            if not h["scanned_at"] and all(h.get(k) == previous.get(k) for k in ("status", "title", "ip", "content_length", "tech")):
                h["scanned_at"] = previous["scanned_at"]
        current[h["url"]] = h
    live_urls = {h["url"] for h in latest_rows or [] if h["status"] > 0}
    hosts = []
    for url, h in sorted(current.items()):
        if not h["first_seen"]:
            return None  # engine did not record lifecycle (legacy data): needs the history walk
        times = [v for v in (h["scanned_at"], h["first_seen"]) if v]
        h["first_seen"] = min(times)
        h["last_seen"] = max(times + [h["last_seen"]])
        h["live"] = url in live_urls if latest_rows is not None else None
        hosts.append(summary_host(h))
    return hosts


def _iter_target_hosts(company, scope_dir):
    """Stream the engine's compact JSONL index when available; legacy files use the cached reader."""
    index_path = P(rdir(company, scope_dir), "httpx_index.jsonl")
    if os.path.isfile(index_path):
        scope = target_scope(company, scope_dir)
        try:
            with open(index_path, encoding="utf-8", errors="ignore") as stream:
                for raw in stream:
                    try:
                        record = json.loads(raw)
                    except ValueError:
                        continue
                    host = normalize_host_record(record, company, scope_dir, scope, keep_payload=False)
                    if host:
                        yield summary_host(host)
            return
        except OSError:
            pass
    yield from _target_hosts(company, scope_dir)


def _http_counts(company, scope_dir):
    names, services = set(), 0
    for item in _iter_target_hosts(company, scope_dir):
        services += 1
        if item.get("host"):
            names.add(item["host"])
    return len(names), services


def _target_hosts(company, scope_dir):
    base = rdir(company, scope_dir)
    sig = tuple(_stat_sig(P(base, n)) for n in ("httpx_results.json", "httpx_results_all.json", "scope.txt"))
    key = (BASE, company, scope_dir)
    hit = _HOSTS.get(key)
    if hit and hit[0] == sig:
        return hit[1]
    with _HOSTS_LOCK:
        hit = _HOSTS.get(key)
        if hit and hit[0] == sig:
            return hit[1]
        hosts = _hosts_fast(company, scope_dir)
        if hosts is None:
            hosts = [summary_host(h) for h in build_inventory(company, scope_dir)["hosts"]]
        newest = max((s[1] for s in sig if s[1]), default=0)
        if newest and time.time_ns() - newest > 2_000_000_000:
            _cache_put(_HOSTS, key, (sig, hosts), 64)
        else:
            _HOSTS.pop(key, None)
        return hosts


def build_hosts(offset=0, limit=VIEW_LIMIT, company="", scope_dir="", live="", status="", cdn="", q="", sort_by="last_seen"):
    """HTTP Services page: filtered server-side and returned one scroll page at a time."""
    offset, limit = _page_args(offset, limit)
    facets = {"companies": set(), "scopes": set(), "cdns": set()}
    query = str(q or "").lower()[:300]
    sorts = {
        "first_seen": lambda x: (as_int(x.get("first_seen")), x.get("url", "")),
        "last_seen": lambda x: (-as_int(x.get("last_seen")), x.get("url", "")),
        "alive": lambda x: (0 if x.get("live") is True else 1, x.get("url", "")),
        "status": lambda x: (as_int(x.get("status")), x.get("url", "")),
    }
    sort_key = sorts.get(sort_by, sorts["last_seen"])
    total = 0

    def matched():
        nonlocal total
        for target_company, target_scope in each_target():
            if company and target_company != company:
                continue
            if scope_dir and target_scope != scope_dir:
                continue
            for item in _iter_target_hosts(target_company, target_scope):
                facets["companies"].add(target_company)
                facets["scopes"].add(target_scope)
                if item.get("cdn") and item.get("cdn") != "-":
                    facets["cdns"].add(item["cdn"])
                if status and str(as_int(item.get("status")) // 100) != status:
                    continue
                if cdn and item.get("cdn") != cdn:
                    continue
                if live:
                    current_live = item.get("live")
                    if live == "unknown" and current_live is not None:
                        continue
                    if live in ("0", "1") and current_live is not (live == "1"):
                        continue
                haystack = " ".join((str(item.get("url", "")), str(item.get("title", "")), " ".join(item.get("tech", []))))
                if query and query not in haystack.lower():
                    continue
                total += 1
                yield item

    selected = heapq.nsmallest(offset + limit, matched(), key=sort_key)
    rows = selected[offset:offset + limit]
    page = {"offset": offset, "limit": limit, "total": total,
            "has_more": offset + len(rows) < total and offset + len(rows) < MAX_VIEW_OFFSET}
    return {"hosts": rows, "page": page, "facets": {key: sorted(values) for key, values in facets.items()}}


def build_signals(offset=0, limit=VIEW_LIMIT):
    """Signals page only needs events; skip the heavy HTTP/DNS history build."""
    events = []
    for company, scope_dir in each_target():
        events.extend(decorate_events(company, scope_dir))
    events.sort(key=lambda x: x.get("ts", 0), reverse=True)
    rows, page = _page(events, offset, limit)
    return {"events": rows, "page": page}



def system():
    out = {"load": os.getloadavg()[0] if hasattr(os, "getloadavg") else 0}
    try:
        st = os.statvfs(BASE if os.path.isdir(BASE) else os.path.expanduser("~"))
        out["disk_free"] = st.f_bavail * st.f_frsize
    except OSError:
        pass
    try:
        mem = dict(line.split(":", 1) for line in open("/proc/meminfo", encoding="utf-8") if ":" in line)
        out["mem_avail"] = int(mem["MemAvailable"].split()[0]) * 1024
    except (OSError, KeyError, ValueError):
        pass
    return out


def start_engine(company, scope):
    parsed = parse_scope(scope)
    if not parsed or not OK_C.fullmatch(company):
        return False, "Invalid company or scope"
    exe = P(BASE, "recon_engine")
    if not os.access(exe, os.X_OK):
        return False, "recon_engine binary not found"
    scope = parsed["scope"]
    scope_dir = scope.replace("*", "WILDCARD")
    if pid_of(company, scope_dir):
        return False, "Already running"
    os.makedirs(rdir(company, scope_dir), exist_ok=True)
    with open(P(rdir(company, scope_dir), "scope.txt"), "w", encoding="utf-8") as f:
        f.write(scope + "\n")
    log = open(P(rdir(company, scope_dir), "recon.log"), "ab")
    process = subprocess.Popen([exe, company, scope], stdout=log, stderr=log,
                               stdin=subprocess.DEVNULL, start_new_session=True,
                               cwd=BASE, close_fds=True)
    if hasattr(os, "setpriority"):
        try:
            os.setpriority(os.PRIO_PROCESS, process.pid, 5)
        except OSError:
            pass
    return True, "Started"


def stop_engine(company, scope_dir):
    pid = pid_of(company, scope_dir)
    if not pid:
        return False, "Not running"
    try:
        os.kill(pid, signal.SIGTERM)
    except OSError:
        return False, "Failed to stop"
    return True, "Stopping"


def reset_cycle(company, scope_dir):
    """Discard only the interrupted cycle and keep all completed historical cycles."""
    if pid_of(company, scope_dir):
        return False, "Stop the target before resetting its current cycle"
    live = rdir(company, scope_dir)
    state_path = P(live, "cycle_state.json")
    state = read_json(state_path, {}) or {}
    run_id = str(state.get("run_id") or "")
    if run_id and re.fullmatch(r"[A-Za-z0-9_.-]+", run_id):
        for path in (P(live, "dns_cycles", run_id), P(live, "httpx_cycles", run_id),
                     P(BASE, "archive", company, scope_dir, run_id)):
            if os.path.isdir(path):
                shutil.rmtree(path, ignore_errors=True)
    work = P(BASE, "work", company, scope_dir)
    if os.path.isdir(work):
        shutil.rmtree(work, ignore_errors=True)
    state["incomplete"] = False
    write_json(state_path, state)
    return True, "Current interrupted cycle reset; completed history was preserved"


def delete_target(company, scope_dir):
    if not OK_C.fullmatch(company) or not OK_DIR.fullmatch(scope_dir) or scope_dir == "." or ".." in scope_dir:
        return False, "Invalid target"
    if pid_of(company, scope_dir):
        return False, "Engine running, stop it first"
    for part in ("result", "known", "archive", "work"):
        path = P(BASE, part, company, scope_dir)
        if os.path.isdir(path):
            shutil.rmtree(path, ignore_errors=True)
    _GC["t"] = 0
    _PG["t"] = 0
    return True, "Target deleted"


def delete_company(company):
    if not OK_C.fullmatch(company):
        return False, "Invalid company"
    family = company_family(company)
    # Deleting a main company intentionally cascades through all descendants.
    descendants = {company}
    changed = True
    while changed:
        changed = False
        for name in family:
            if name not in descendants and load_company_state(name).get("parent") in descendants:
                descendants.add(name); changed = True
    for name in descendants:
        result_dir = P(BASE, "result", name)
        if os.path.isdir(result_dir):
            for scope_dir in os.listdir(result_dir):
                if pid_of(name, scope_dir):
                    return False, f"Engine running for {name}; stop it first"
    for name in descendants:
        for part in ("result", "known", "archive", "work"):
            path = P(BASE, part, name)
            if os.path.isdir(path): shutil.rmtree(path, ignore_errors=True)
        try: os.remove(company_state_path(name))
        except OSError: pass
    _GC["t"] = 0
    _PG["t"] = 0
    return True, f"Deleted {len(descendants)} company record(s), archives, and recon data"


def excl_path(company):
    return P(BASE, "result", company, "exclusions.txt")


class H(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def reply(self, code, body, ctype="application/json", extra=None):
        raw = body if isinstance(body, bytes) else body.encode("utf-8")
        use_gzip = "gzip" in self.headers.get("Accept-Encoding", "").lower() and len(raw) > 1024
        if use_gzip:
            raw = gzip.compress(raw, 6)
        self.send_response(code)
        self.send_header("Content-Type", ctype + "; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        if use_gzip:
            self.send_header("Content-Encoding", "gzip")
        self.send_header("Vary", "Accept-Encoding")
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Content-Security-Policy", "default-src 'none'; img-src 'self' data:; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'")
        for key, value in (extra or {}).items():
            self.send_header(key, value)
        self.end_headers()
        self.wfile.write(raw)

    def authed(self):
        if not auth_configured():
            return True
        cookie = SimpleCookie(self.headers.get("Cookie", ""))
        token = cookie.get("felix_session")
        session = SESSIONS.get(token.value if token else "")
        if session and session.get("expires", 0) > time.time():
            return True
        header = self.headers.get("Authorization", "")
        if header.startswith("Basic "):
            try:
                user, _, password = base64.b64decode(header[6:]).decode().partition(":")
                return hmac.compare_digest(user.encode(), USER.encode()) and hmac.compare_digest(password.encode(), PASSWORD.encode())
            except Exception:
                pass
        return False

    def deny(self):
        if self.path.startswith("/api/"):
            return self.reply(401, '{"ok":false,"message":"Login required"}')
        self.reply(302, b"", "text/plain", {"Location": "/login"})

    def do_POST(self):
        path = urlparse(self.path).path
        if path in ("/api/login", "/farhad/signup"):
            try:
                length = min(int(self.headers.get("Content-Length", "0")), 65536)
                data = json.loads(self.rfile.read(length) or b"{}")
            except Exception:
                return self.reply(400, '{"ok":false,"message":"Invalid request"}')
            username, password = str(data.get("username", "")), str(data.get("password", ""))
            if path == "/farhad/signup":
                if auth_configured(): return self.reply(404, '{"ok":false,"message":"Not found"}')
                if not (3 <= len(username) <= 80 and len(password) >= 10):
                    return self.reply(400, '{"ok":false,"message":"Use a username and at least 10 password characters"}')
                save_credentials(username, password, str(data.get("telegram_token", ""))[:300], str(data.get("telegram_chat_id", ""))[:100])
            elif not verify_credentials(username, password):
                time.sleep(0.6)
                return self.reply(401, '{"ok":false,"message":"Invalid username or password"}')
            with _AUTH_LOCK:
                state = auth_state()
                device_key = self.client_address[0] + "\0" + self.headers.get("User-Agent", "unknown")
                fingerprint = hashlib.sha256(device_key.encode()).hexdigest()[:24]
                device = state["devices"].get(fingerprint, {})
                first = not state["devices"]
                device.update({"ip": self.client_address[0], "user_agent": self.headers.get("User-Agent", "")[:300],
                               "last_seen": int(time.time()), "approved": bool(device.get("approved") or first)})
                state["devices"][fingerprint] = device
                write_json(AUTH_F, state)
                if not device["approved"]:
                    return self.reply(403, '{"ok":false,"message":"This device is waiting for approval in Settings"}')
                token = secrets.token_urlsafe(32)
                SESSIONS[token] = {"expires": time.time() + 86400 * 14, "device": fingerprint}
            return self.reply(200, '{"ok":true,"message":"Signed in"}', extra={"Set-Cookie": f"felix_session={token}; Path=/; HttpOnly; SameSite=Strict; Max-Age=1209600"})
        if not self.authed():
            return self.deny()
        origin = self.headers.get("Origin")
        if (origin and urlparse(origin).netloc != self.headers.get("Host")) or not self.headers.get("Content-Type", "").startswith("application/json"):
            return self.reply(403, '{"ok":false,"message":"Forbidden"}')
        try:
            length = int(self.headers.get("Content-Length", "0"))
            if length < 0 or length > 65536:
                return self.reply(413, '{"ok":false,"message":"Request too large"}')
            data = json.loads(self.rfile.read(length) or b"{}")
            if not isinstance(data, dict):
                raise ValueError("JSON object required")
        except Exception:
            return self.reply(400, '{"ok":false,"message":"Invalid JSON"}')

        company = str(data.get("company", "")).strip()
        scope_in = str(data.get("scope", "")).strip().lower()
        path = urlparse(self.path).path
        if company and not OK_C.fullmatch(company):
            return self.reply(400, '{"ok":false,"message":"Invalid company name"}')

        ok, message = False, "Unknown action"
        if path == "/api/logout":
            cookie = SimpleCookie(self.headers.get("Cookie", "")); token = cookie.get("felix_session")
            if token: SESSIONS.pop(token.value, None)
            return self.reply(200, '{"ok":true,"message":"Signed out"}', extra={"Set-Cookie":"felix_session=; Path=/; Max-Age=0; HttpOnly; SameSite=Strict"})
        if path == "/api/settings":
            state = auth_state()
            current = str(data.get("current_password", ""))
            if data.get("new_password") or data.get("username"):
                if not verify_credentials(state.get("username", USER), current):
                    return self.reply(403, '{"ok":false,"message":"Current password is required"}')
                username = str(data.get("username") or state.get("username") or USER)
                password = str(data.get("new_password") or current)
                if len(password) < 10:
                    return self.reply(400, '{"ok":false,"message":"Password must be at least 10 characters"}')
                save_credentials(username, password)
                state = auth_state()
            if "telegram_token" in data or "telegram_chat_id" in data:
                update_recon_env({"TELEGRAM_BOT_TOKEN": data.get("telegram_token"), "CHAT_ID": data.get("telegram_chat_id")})
            if "github_token" in data: state["github_token"] = str(data.get("github_token") or "")[:500]
            if "github_repo" in data: state["github_repo"] = str(data.get("github_repo") or "")[:300]
            action, device_id = str(data.get("device_action", "")), str(data.get("device_id", ""))
            if device_id in state.get("devices", {}) and action in ("approve", "revoke"):
                state["devices"][device_id]["approved"] = action == "approve"
                if action == "revoke":
                    for session_token, session in list(SESSIONS.items()):
                        if session.get("device") == device_id: SESSIONS.pop(session_token, None)
            write_json(AUTH_F, state)
            return self.reply(200, '{"ok":true,"message":"Settings saved"}')
        if path == "/api/github_commit":
            state = auth_state(); token = str(state.get("github_token") or ""); repo = str(state.get("github_repo") or "")
            if not token or not re.fullmatch(r"https://github\.com/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+(?:\.git)?", repo):
                return self.reply(400, '{"ok":false,"message":"Configure a valid private GitHub repository and token first"}')
            message = str(data.get("message") or "Update FELIX-764")[:200]
            project = os.path.dirname(os.path.abspath(__file__))
            env = os.environ.copy(); env.update({"GIT_CONFIG_COUNT":"1", "GIT_CONFIG_KEY_0":"http.extraHeader",
                                                  "GIT_CONFIG_VALUE_0":f"Authorization: Bearer {token}"})
            try:
                def git(*args, check=True):
                    return subprocess.run(["git", *args], cwd=project, env=env, capture_output=True, text=True,
                                          timeout=180, check=check)
                if not os.path.isdir(P(project, ".git")): git("init")
                git("config", "user.name", "FELIX-764 Panel"); git("config", "user.email", "felix-764@local")
                if git("remote", "get-url", "origin", check=False).returncode: git("remote", "add", "origin", repo)
                else: git("remote", "set-url", "origin", repo)
                git("add", "-A")
                commit = git("commit", "-m", message, check=False)
                if commit.returncode and "nothing to commit" not in (commit.stdout + commit.stderr).lower():
                    raise RuntimeError(commit.stderr[-500:])
                branch = git("branch", "--show-current", check=False).stdout.strip() or "main"
                pushed = git("push", "-u", "origin", branch, check=False)
                if pushed.returncode: raise RuntimeError(pushed.stderr[-500:])
                return self.reply(200, json.dumps({"ok":True,"message":f"Committed and pushed to {branch}"}))
            except (OSError, subprocess.SubprocessError, RuntimeError) as exc:
                return self.reply(400, json.dumps({"ok":False,"message":str(exc)[:500]}))
        if path == "/api/create_company":
            if not company:
                return self.reply(400, '{"ok":false,"message":"Name required"}')
            os.makedirs(P(BASE, "result", company), exist_ok=True)
            parent = str(data.get("parent") or "").strip() or None
            if parent:
                if parent == company or not os.path.isdir(P(BASE, "result", parent)):
                    return self.reply(400, '{"ok":false,"message":"Invalid parent company"}')
                parent_state = load_company_state(parent)
                state = load_company_state(company)
                state["parent"] = parent
                state["tier"] = min(20, as_int(parent_state.get("tier"), 1) + 1)
                save_company_state(company, state)
            ok, message = True, "Company created"
        elif path == "/api/add_exclusion":
            regex = str(data.get("regex", "")).strip()
            if not regex or not company:
                return self.reply(400, '{"ok":false,"message":"Fill both fields"}')
            try:
                re.compile(regex)
            except re.error:
                return self.reply(400, '{"ok":false,"message":"Invalid regex"}')
            os.makedirs(P(BASE, "result", company), exist_ok=True)
            with open(excl_path(company), "a", encoding="utf-8") as f:
                f.write(regex + "\n")
            ok, message = True, "Exclusion added"
        elif path == "/api/del_exclusion":
            regex = str(data.get("regex", "")).strip()
            if not company:
                return self.reply(400, '{"ok":false,"message":"Company required"}')
            keep = [x for x in lines(excl_path(company)) if x != regex]
            with open(excl_path(company), "w", encoding="utf-8") as f:
                f.write("\n".join(keep) + ("\n" if keep else ""))
            ok, message = True, "Exclusion deleted"
        elif path == "/api/add_target":
            parsed = parse_scope(scope_in)
            if not parsed or not company:
                return self.reply(400, '{"ok":false,"message":"Invalid scope"}')
            scope_dir = add_stopped_target(company, parsed["scope"])
            save_target_config(company, scope_dir, data.get("wordlists", []))
            ok, message = start_engine(company, parsed["scope"])
        elif path == "/api/edit_target":
            old_dir = str(data.get("old_domain", ""))
            new_scope = str(data.get("new_scope", "")).strip().lower()
            parsed = parse_scope(new_scope)
            if not parsed or not OK_DIR.fullmatch(old_dir) or ".." in old_dir or not company:
                return self.reply(400, '{"ok":false,"message":"Invalid target or new scope"}')
            new_dir = parsed["scope"].replace("*", "WILDCARD")
            was_running = bool(pid_of(company, old_dir))
            pairs = [(P(BASE, part, company, old_dir), P(BASE, part, company, new_dir))
                     for part in ("result", "known", "archive", "work")]
            if new_dir != old_dir and any(os.path.isdir(old_path) and os.path.exists(new_path)
                                         for old_path, new_path in pairs):
                return self.reply(409, json.dumps({"ok": False, "message": "Destination already exists"}))
            if was_running:
                stop_engine(company, old_dir)
                time.sleep(1)
            if new_dir != old_dir:
                for old_path, new_path in pairs:
                    if os.path.isdir(old_path):
                        os.makedirs(os.path.dirname(new_path), exist_ok=True)
                        os.rename(old_path, new_path)
            result_dir = P(BASE, "result", company, new_dir)
            if not os.path.isdir(result_dir):
                return self.reply(404, '{"ok":false,"message":"Target not found"}')
            with open(P(result_dir, "scope.txt"), "w", encoding="utf-8") as f:
                f.write(parsed["scope"] + "\n")
            save_target_config(company, new_dir, data.get("wordlists", target_config(company, new_dir).get("wordlists", [])))
            if was_running:
                ok, message = start_engine(company, parsed["scope"])
            else:
                ok, message = True, "Scope updated; target remains stopped"
        elif path == "/api/control" and data.get("action") in ("start", "stop", "reset"):
            parsed = parse_scope(scope_in)
            if not parsed or not company:
                return self.reply(400, '{"ok":false,"message":"Invalid scope"}')
            if data["action"] == "start":
                ok, message = start_engine(company, parsed["scope"])
            elif data["action"] == "stop":
                ok, message = stop_engine(company, parsed["scope"].replace("*", "WILDCARD"))
            else:
                ok, message = reset_cycle(company, parsed["scope"].replace("*", "WILDCARD"))
        elif path == "/api/delete_company":
            ok, message = delete_company(company)
        elif path == "/api/delete_target":
            ok, message = delete_target(company, str(data.get("domain", "")))
        elif path == "/api/add_network_asset":
            if not os.path.isdir(P(BASE, "result", company)):
                return self.reply(404, '{"ok":false,"message":"Company not found"}')
            try:
                asset, created = add_network_asset(company, data.get("asset", ""), "manual")
                ok = True
                message = "Network asset added" if created else "Network asset already exists"
                return self.reply(200, json.dumps({"ok": ok, "message": message, "asset": asset}))
            except ValueError as exc:
                return self.reply(400, json.dumps({"ok": False, "message": str(exc)}))
        elif path == "/api/delete_network_asset":
            ok = delete_network_asset(company, str(data.get("id", "")))
            message = "Network asset deleted" if ok else "Network asset not found"
        elif path == "/api/import_company":
            try:
                report = import_company_assets(company, data.get("payload", ""), str(data.get("source", "bulk"))[:40])
                return self.reply(200, json.dumps({"ok": True, "message": "Import completed", "report": report}))
            except ValueError as exc:
                return self.reply(400, json.dumps({"ok": False, "message": str(exc)}))
        elif path == "/api/recommendation":
            try:
                if isinstance(data.get("ids"), list):
                    message = recommendation_action_many(company, str(data.get("kind", "")),
                                                         data.get("ids"), str(data.get("action", "")))
                else:
                    message = recommendation_action(company, str(data.get("kind", "")), str(data.get("id", "")),
                                                    str(data.get("action", "")))
                ok = True
            except ValueError as exc:
                return self.reply(400, json.dumps({"ok": False, "message": str(exc)}))
            except KeyError as exc:
                return self.reply(404, json.dumps({"ok": False, "message": str(exc.args[0])}))
        elif path == "/api/resolve":
            state = load_state()
            sid = str(data.get("id", ""))[:500]
            if data.get("resolved"):
                state["resolved"][sid] = int(time.time())
            else:
                state["resolved"].pop(sid, None)
            write_json(STATE_F, state)
            _GC["t"] = 0
            _PG["t"] = 0
            ok, message = True, "Updated"
        elif path == "/api/prefs":
            state = load_state()
            prefs = data.get("prefs", {})
            if not isinstance(prefs, dict):
                return self.reply(400, '{"ok":false,"message":"Invalid preferences"}')
            for typ, value in prefs.items():
                if typ in SIG_TYPES and isinstance(value, dict) and value.get("sev") in SEVERITIES:
                    state["prefs"][typ] = {"sev": value["sev"], "enabled": bool(value.get("enabled"))}
            write_json(STATE_F, state)
            _GC["t"] = 0
            _PG["t"] = 0
            ok, message = True, "Preferences saved"
        self.reply(200 if ok else 400, json.dumps({"ok": ok, "message": message}))

    def do_GET(self):
        parsed = urlparse(self.path)
        if parsed.path in ("/favicon.ico", "/favicon.svg"):
            return self.reply(200, FAVICON_SVG, "image/svg+xml")
        if parsed.path == "/login":
            if self.authed(): return self.reply(302, b"", "text/plain", {"Location":"/"})
            return self.reply(200, LOGIN_PAGE, "text/html")
        if parsed.path == "/farhad/signup":
            if auth_configured(): return self.reply(404, "Not found", "text/plain")
            return self.reply(200, SIGNUP_PAGE, "text/html")
        if not self.authed():
            return self.deny()
        query = {k: v[0] for k, v in parse_qs(parsed.query).items()}
        if parsed.path == "/":
            return self.reply(200, PAGE, "text/html")
        if parsed.path == "/api/targets":
            return self.reply(200, json.dumps(targets()))
        if parsed.path == "/api/system":
            return self.reply(200, json.dumps(system()))
        if parsed.path == "/api/global":
            return self.reply(200, json.dumps(build_global()))
        if parsed.path == "/api/hosts":
            return self.reply(200, json.dumps(build_hosts(query.get("offset", 0), query.get("limit", VIEW_LIMIT),
                                                          query.get("c", ""), query.get("d", ""), query.get("live", ""),
                                                          query.get("status", ""), query.get("cdn", ""), query.get("q", ""),
                                                          query.get("sort", "last_seen"))))
        if parsed.path == "/api/signals":
            return self.reply(200, json.dumps(build_signals(query.get("offset", 0), query.get("limit", VIEW_LIMIT))))
        if parsed.path == "/api/companies":
            return self.reply(200, json.dumps(companies()))
        if parsed.path == "/api/company":
            try:
                return self.reply(200, json.dumps(company_view(query.get("c", ""), query.get("tab", "overview"),
                                                                query.get("kind", "domain"), query.get("q", ""),
                                                                query.get("offset", 0), query.get("limit", COMPANY_PAGE_SIZE))))
            except KeyError as exc:
                return self.reply(404, json.dumps({"message": str(exc.args[0])}))
        if parsed.path == "/api/scan_status":
            return self.reply(200, json.dumps(scan_status()))
        if parsed.path == "/api/prefs":
            state = load_state()
            env = os.path.expanduser("~/.recon_env")
            try:
                env_text = open(env, encoding="utf-8", errors="ignore").read()
            except OSError:
                env_text = ""
            telegram = bool(re.search(r"(?m)^\s*(?:export\s+)?TELEGRAM_BOT_TOKEN\s*=\s*\S+", env_text) and re.search(r"(?m)^\s*(?:export\s+)?CHAT_ID\s*=\s*\S+", env_text))
            return self.reply(200, json.dumps({"prefs": state["prefs"], "telegram": telegram, "telegram_since": mtime(env)}))
        if parsed.path == "/api/settings":
            state = auth_state()
            devices = [{"id": key, **value} for key, value in state.get("devices", {}).items()]
            devices.sort(key=lambda item: item.get("last_seen", 0), reverse=True)
            return self.reply(200, json.dumps({"username": state.get("username", USER), "devices": devices,
                                               "github_repo": state.get("github_repo", ""),
                                               "github_token_set": bool(state.get("github_token"))}))
        company, scope_dir = query.get("c", ""), query.get("d", "")
        if parsed.path in ("/api/subdomain", "/api/service"):
            try:
                if parsed.path == "/api/subdomain":
                    data = build_subdomain(company, scope_dir, query.get("h", ""))
                else:
                    data = build_service(company, scope_dir, query.get("u", ""))
                return self.reply(200, json.dumps(data))
            except ValueError as exc:
                return self.reply(400, json.dumps({"message": str(exc)}))
            except KeyError as exc:
                return self.reply(404, json.dumps({"message": str(exc.args[0])}))
        if parsed.path == "/api/data" and OK_C.fullmatch(company) and OK_DIR.fullmatch(scope_dir) and ".." not in scope_dir and os.path.isdir(P(BASE, "result", company, scope_dir)):
            return self.reply(200, json.dumps(domain_view(company, scope_dir, query.get("tab", "overview"), query.get("q", ""),
                                                          query.get("offset", 0), query.get("limit", VIEW_LIMIT))))
        if parsed.path == "/api/exclusions":
            out = []
            root = P(BASE, "result")
            for comp in (os.listdir(root) if os.path.isdir(root) else []):
                if not OK_C.fullmatch(comp):
                    continue
                path = excl_path(comp)
                for regex in lines(path):
                    out.append({"company": comp, "regex": regex, "created": mtime(path)})
            return self.reply(200, json.dumps(out))
        return self.reply(404, "Not found", "text/plain")


PAGE = r'''<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>FELIX-764</title><link rel="icon" type="image/svg+xml" href="/favicon.svg">
<style>
:root{--bg:#07070d;--side:#0b0b14;--panel:rgba(255,255,255,.035);--panel2:rgba(255,255,255,.06);--bd:rgba(255,255,255,.08);--tx:#ececf4;--mut:#8b8ba3;--acc:#8b5cf6;--acc2:#22d3ee;--grad:linear-gradient(135deg,#8b5cf6,#22d3ee);--red:#f43f5e;--grn:#34d399;--blu:#60a5fa;--yel:#fbbf24;--org:#fb923c;color-scheme:dark}
*{box-sizing:border-box}::-webkit-scrollbar{width:10px;height:10px}::-webkit-scrollbar-thumb{background:#27273a;border-radius:8px}::-webkit-scrollbar-track{background:transparent}
body{margin:0;background:var(--bg);color:var(--tx);font:14px/1.55 Inter,ui-sans-serif,-apple-system,"Segoe UI",Roboto,sans-serif;display:flex;height:100vh;overflow:hidden;-webkit-font-smoothing:antialiased}
aside{background:var(--side);border-right:1px solid var(--bd);width:250px;display:flex;flex-direction:column;flex-shrink:0}.logo{display:flex;align-items:center;gap:12px;font-weight:800;font-size:18px;letter-spacing:.4px;padding:22px 20px;cursor:pointer;background:var(--grad);-webkit-background-clip:text;background-clip:text;color:transparent}.recon-logo{width:26px;height:26px;display:inline-flex;flex-shrink:0;filter:drop-shadow(0 0 7px rgba(242,24,61,.4));animation:recon-spin 8s linear infinite}.recon-logo svg{width:100%;height:100%}@keyframes recon-spin{to{transform:rotate(360deg)}}@media(prefers-reduced-motion:reduce){.recon-logo{animation:none}}
nav{flex:1;overflow-y:auto;padding:8px 12px}.ni{display:flex;align-items:center;gap:12px;padding:10px 12px;border-radius:10px;cursor:pointer;color:var(--mut);font-weight:500;margin-bottom:4px;font-size:13.5px}.ni:hover{background:var(--panel2);color:var(--tx)}.ni.on{background:linear-gradient(90deg,rgba(139,92,246,.22),rgba(34,211,238,.06));color:#fff;box-shadow:inset 0 0 0 1px rgba(139,92,246,.35)}.me{border-top:1px solid var(--bd);padding:14px 20px;font-size:12px;color:var(--mut)}
main{flex:1;display:flex;flex-direction:column;min-width:0;background:radial-gradient(900px 420px at 85% -10%,rgba(139,92,246,.13),transparent 60%),radial-gradient(700px 380px at 0% 110%,rgba(34,211,238,.07),transparent 60%)}.top{height:58px;border-bottom:1px solid var(--bd);display:flex;align-items:center;padding:0 32px;gap:16px;flex-shrink:0}.bc{color:var(--mut);font-size:13px}.bc b{color:var(--tx)}.content{padding:30px;flex:1;overflow-y:auto}
button,input,select{font:inherit;color:var(--tx)}.in,select{background:rgba(255,255,255,.04);border:1px solid var(--bd);border-radius:10px;padding:9px 13px;font-size:13px}.in:focus,select:focus{border-color:var(--acc);outline:none;box-shadow:0 0 0 3px rgba(139,92,246,.2)}select option{background:#14141f}.btn{background:var(--panel2);border:1px solid var(--bd);border-radius:10px;padding:9px 16px;cursor:pointer;font-weight:600;font-size:13px}.btn:hover{background:rgba(255,255,255,.1)}.btn.sm{padding:5px 11px;font-size:11.5px;border-radius:8px}.btn.pri{background:var(--grad);border-color:transparent;color:#fff}.btn.grn{background:linear-gradient(135deg,#10b981,#34d399);border-color:transparent;color:#04130d}.btn.bad{color:#fda4af;border-color:rgba(244,63,94,.4);background:rgba(244,63,94,.08)}
.mut{color:var(--mut)}.sp{flex:1}h2{margin:0;font-size:26px;font-weight:700;letter-spacing:-.4px}h3{margin:0 0 14px;font-size:15px;font-weight:600}.card{background:var(--panel);border:1px solid var(--bd);border-radius:14px;padding:22px}.grid{display:grid;gap:16px;grid-template-columns:repeat(auto-fill,minmax(190px,1fr));margin:22px 0}.tw{overflow:auto;border:1px solid var(--bd);border-radius:14px;background:var(--panel)}table{border-collapse:collapse;width:100%;text-align:left}th,td{padding:12px 16px;border-bottom:1px solid var(--bd);vertical-align:middle;font-size:13px}th{font-size:11px;color:var(--mut);font-weight:600;text-transform:uppercase;letter-spacing:.8px;background:rgba(255,255,255,.02)}tr:last-child td{border-bottom:0}tr.cl{cursor:pointer}tbody tr:hover td{background:rgba(139,92,246,.07)}
.pill{display:inline-block;padding:2px 11px;border-radius:999px;font-size:11px;font-weight:600;border:1px solid var(--bd);background:rgba(255,255,255,.04)}.pill.g{color:var(--grn);border-color:rgba(52,211,153,.35);background:rgba(52,211,153,.1)}.pill.y{color:var(--yel);border-color:rgba(251,191,36,.35);background:rgba(251,191,36,.1)}.pill.b{color:var(--blu);border-color:rgba(96,165,250,.35);background:rgba(96,165,250,.1)}.pill.r{color:#fb7185;border-color:rgba(244,63,94,.4);background:rgba(244,63,94,.12)}.pill.o{color:var(--org);border-color:rgba(251,146,60,.35);background:rgba(251,146,60,.1)}.CRITICAL{color:#fb7185}.HIGH{color:var(--org)}.MEDIUM{color:var(--yel)}.LOW{color:var(--blu)}
a{color:var(--acc2);text-decoration:none}a:hover{text-decoration:underline}.mono{font-family:ui-monospace,"JetBrains Mono",Menlo,monospace;overflow-wrap:anywhere}.chip{display:inline-block;background:rgba(255,255,255,.06);border:1px solid var(--bd);border-radius:6px;padding:1px 8px;margin:2px 4px 2px 0;font-size:11px}.tabs{display:flex;gap:4px;border-bottom:1px solid var(--bd);margin:22px 0 18px}.tab{padding:11px 18px;cursor:pointer;color:var(--mut);border-bottom:2px solid transparent;font-weight:600}.tab.on{color:#fff;border-color:var(--acc2)}.bar{display:flex;gap:10px;align-items:center;margin:16px 0;background:var(--panel);padding:12px;border-radius:14px;border:1px solid var(--bd);flex-wrap:wrap}.chk{width:22px;height:22px;border:1px solid var(--bd);border-radius:7px;display:inline-flex;align-items:center;justify-content:center;cursor:pointer;color:var(--grn)}.prog{height:8px;background:rgba(255,255,255,.08);border-radius:4px;overflow:hidden;min-width:140px;display:inline-block;vertical-align:middle}.prog i{display:block;height:100%;background:var(--grad)}.live-badge{display:inline-flex;align-items:center;gap:6px;padding:4px 12px;border-radius:20px;font-size:11px;font-weight:700;background:rgba(16,185,129,.1);border:1px solid rgba(16,185,129,.35);color:#34d399}.live-badge:before{content:"";width:6px;height:6px;border-radius:50%;background:#34d399}
#toast{position:fixed;right:24px;bottom:24px;display:flex;flex-direction:column;gap:10px;z-index:50}.tt{background:#14141f;border:1px solid var(--bd);border-left:3px solid var(--acc);padding:12px 18px;border-radius:10px;font-size:13px;box-shadow:0 10px 30px rgba(0,0,0,.5)}dialog{background:#0f0f19;color:var(--tx);border:1px solid var(--bd);border-radius:16px;padding:26px;width:820px;max-width:92vw;box-shadow:0 30px 80px rgba(0,0,0,.7)}dialog::backdrop{background:rgba(0,0,0,.75)}pre.box{background:#05050a;padding:16px;border-radius:10px;border:1px solid var(--bd);max-height:50vh;overflow:auto;white-space:pre-wrap;font-size:12px;color:#a1a1b5}.muted-row{opacity:.5;background:rgba(255,255,255,.02)}
@media(max-width:860px){aside{width:64px}.ni{font-size:0;justify-content:center}.logo{font-size:0}.me{display:none}.content{padding:18px}.top{padding:0 18px}}
/* Restrained dark styling, matching the supplied recon dashboard. */
:root{--bg:#080808;--side:#0c0c0c;--panel:#131313;--panel2:#1b1b1b;--bd:#252525;--tx:#e8e8e8;--mut:#909090;--acc:#e91535;--acc2:#6292d3;--grad:linear-gradient(135deg,#e91535,#ce1631);--red:#e91535;color-scheme:dark}
body{font-size:13px;line-height:1.5}aside{width:210px}.logo{font-size:15px;padding:18px 16px;gap:9px;letter-spacing:.5px;background:none;color:var(--tx);border-bottom:1px solid var(--bd)}.recon-logo{width:22px;height:22px}nav{padding:8px}.ni{padding:7px 9px;border-radius:4px;font-size:13px;gap:7px}.ni.on{background:#1c1c1c;box-shadow:inset 2px 0 var(--acc)}.me{padding:14px 16px}main{background:var(--bg)}.top{height:52px;padding:0 22px}.content{padding:22px}.bc{font-size:12px}.bc a{color:var(--mut)}.row{display:flex;align-items:center;gap:9px;flex-wrap:wrap}.page-heading{margin:0 0 18px}.page-heading h2{font-size:20px;font-weight:650;letter-spacing:-.2px}.page-heading h2.mono{font-size:19px}.card,.tw,.bar{border-radius:5px}.card{padding:18px}.detail-card{margin:0 0 14px}.detail-card>.tabs{margin-top:-5px}.btn,.in,select{border-radius:4px;padding:6px 10px;font-size:12px;background:#101010}.btn{font-weight:500}.btn.sm{border-radius:4px;padding:3px 7px;font-size:11px}.btn.pri{background:var(--acc);border-color:var(--acc);color:#fff}.btn.grn{background:var(--acc);color:#fff}.btn:hover{background:#292929}.btn.pri:hover,.btn.grn:hover{background:#c91430}.btn[disabled]{opacity:.45;cursor:default}.in:focus,select:focus{box-shadow:0 0 0 2px #e9153522;border-color:var(--acc)}select option{background:#161616}h3{font-size:14px;margin-bottom:14px}th,td{padding:10px 9px;font-size:12px;border-color:#242424}th{font-size:10px;font-weight:600;letter-spacing:.6px;background:transparent}tbody tr:hover td{background:#191919}.pill{font-size:10px;padding:1px 7px;line-height:1.4}.chip{font-size:10px;border-radius:10px;padding:0 7px;background:#0b0b0b}.pill.g{color:#55b89b;border-color:#1c5144;background:#12322a}.pill.y{color:#ddb14c;border-color:#55411b;background:#30250f}.pill.o{color:#db935a;border-color:#593519;background:#301e11}.pill.b{color:#6ca1d8;border-color:#284261;background:#182a3e}.pill.r{color:#df727f;border-color:#582831;background:#34191e}.tabs{margin:0 0 18px;gap:0}.tab{padding:10px 12px;font-size:12px;font-weight:500;border-bottom-width:2px}.tab.on{border-color:var(--acc);color:#fff}.tab:hover{text-decoration:none;background:#191919}.small{font-size:11px}.empty{text-align:center;color:var(--mut);padding:28px 12px}.table-scroll{overflow-x:auto}.overview-grid{display:grid;grid-template-columns:1fr 1fr 1.2fr;gap:24px;padding:0 0 5px}.overview-grid section{min-width:0}.lifecycle{display:grid;grid-template-columns:105px 1fr;gap:9px 12px;margin:0;font-size:12px}.lifecycle dt{color:var(--mut)}.lifecycle dd{margin:0}.source-row{display:flex;align-items:center;gap:7px;font-size:11px;margin-bottom:7px;flex-wrap:wrap}.service-summary{margin-bottom:12px}.service-summary .mono{font-size:11px}.external{color:var(--mut);border:1px solid var(--bd);border-radius:3px;display:inline-flex;align-items:center;justify-content:center;min-width:16px;height:16px;font:13px/1 ui-sans-serif,sans-serif;flex-shrink:0}.external:hover{color:#fff;text-decoration:none}.snapshot-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:16px;margin:12px 0 18px}.snapshot-grid>div>.mut{display:block;font-size:11px;margin-bottom:4px}.snapshot-section{border-top:1px solid var(--bd);padding-top:12px;margin-top:14px}.snapshot-section>.mut{font-size:11px;margin-bottom:8px}pre.box{background:#060606;color:#d1d1d1;border-radius:4px;font-size:11px;line-height:1.6;overflow-wrap:anywhere;max-height:380px}.response-body{margin:0}.history-group{padding-top:12px;margin-top:14px;border-top:1px solid var(--bd)}.history-group:first-child{border-top:0;padding-top:0;margin-top:0}.history-group h3{margin:0;font-size:12px}.history-note{font-size:11px;color:var(--mut);margin:12px 0 18px}.signal-detail{max-width:340px;white-space:pre-line;font-size:11px;color:var(--mut);max-height:72px;overflow:hidden;margin-bottom:7px}.severity-breakdown{padding:11px 16px;gap:6px}.signal-filters{margin:12px 0}.signal-filters .row{gap:8px}.advanced-signals{margin-top:14px;border-top:1px solid var(--bd);padding-top:14px}.advanced-signals[hidden]{display:none}.advanced-signals input.in{flex:1;min-width:180px}.table-toolbar{margin:14px 0 10px}.metric{display:flex;flex-direction:column;gap:8px}.metric>.mut{font-size:11px}.metric strong{font-size:26px;font-weight:600}.grid{margin:16px 0;gap:12px}dialog{border-radius:6px;background:#141414}dialog .small a{display:inline-block}.tt{background:#191919;border-radius:4px}.prog i{background:var(--acc)}input[type=checkbox]{accent-color:var(--acc)}
.lazy-sentinel{text-align:center;padding:16px 8px;font-size:11px;min-height:48px}
.company-section{margin-top:18px}.company-section>.row{margin-bottom:10px}.company-list-scroll{max-height:460px;overflow:auto;border:1px solid var(--bd);border-radius:5px;overscroll-behavior:contain}.company-list-scroll>.tw{border:0;border-radius:0}.company-list-scroll th{position:sticky;top:0;background:#131313;z-index:1}.metric-strip{grid-template-columns:repeat(auto-fit,minmax(145px,1fr))}.asset-warning{color:#df727f;border-color:#582831;background:#34191e}.section-sentinel{text-align:center;padding:12px;color:var(--mut);font-size:11px}.section-sentinel .btn{min-width:132px}.import-box{width:100%;min-height:240px;resize:vertical;background:#0b0b0b;border:1px solid var(--bd);border-radius:4px;color:var(--tx);padding:12px;font:12px/1.6 ui-monospace,monospace}.help-list{margin:10px 0 16px;padding-left:18px;color:var(--mut);font-size:12px}.status-badges{display:flex;gap:4px;flex-wrap:wrap}.company-actions{justify-content:flex-end}.resource-note{border-left:2px solid #ddb14c;padding-left:10px;margin:12px 0;color:var(--mut);font-size:11px}
@media(max-width:1050px){.overview-grid{grid-template-columns:1fr 1fr}.overview-grid section:last-child{grid-column:1/-1}}@media(max-width:860px){aside{width:58px}.logo{font-size:0;padding:16px 17px}.ni{font-size:0}.content{padding:16px}.top{padding:0 16px}.overview-grid{grid-template-columns:1fr}.overview-grid section:last-child{grid-column:auto}.page-heading h2.mono{font-size:15px}.snapshot-grid{grid-template-columns:repeat(2,minmax(0,1fr))}.bc{overflow:hidden;text-overflow:ellipsis;white-space:nowrap}.signal-filters select,.signal-filters .in{flex:1;min-width:110px}}

</style></head><body>
<aside><div class="logo" onclick="go('companies')"><span class="recon-logo" aria-hidden="true"><svg viewBox="0 0 64 64"><rect width="64" height="64" rx="16" fill="#111"/><g fill="none" stroke="#f2183d" stroke-width="3"><circle cx="32" cy="32" r="22"/><circle cx="32" cy="32" r="12"/><path d="M32 6v8M32 50v8M6 32h8M50 32h8"/></g><path d="M32 32 49 18a22 22 0 0 1 5 14Z" fill="#f2183d" opacity=".78"/><circle cx="32" cy="32" r="4" fill="#fff"/></svg></span><span style="color:#fff">FELIX</span><span style="color:#777;margin-left:-8px">-</span><span style="color:#e91535;margin-left:-8px">764</span></div><nav id="nav"></nav><div class="me"><span id="sys">loading...</span><div class="row" style="margin-top:9px"><button class="btn sm" onclick="go('settings')">Settings</button><button class="btn sm bad" onclick="logout()">Log out</button></div></div></aside>
<main><div class="top"><div class="bc" id="bc"></div><span class="sp"></span><div class="mono mut" style="font-size:12px" id="clock"></div></div><div class="content" id="main"></div></main>
<div id="toast"></div><dialog id="dlg"><h3 id="dt"></h3><div id="db"></div><div class="row" style="justify-content:flex-end;margin-top:16px"><button class="btn" onclick="$('#dlg').close()">Close</button></div></dialog>
<script>
const $=s=>document.querySelector(s),esc=s=>String(s??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const num=n=>Number(n||0).toLocaleString(),fmt=t=>t?new Date(t*1000).toISOString().slice(0,16).replace('T',' '):'-',ago=t=>{if(!t)return'-';const d=t-Date.now()/1000,a=Math.abs(d),h=Math.floor(a/3600),m=Math.floor(a%3600/60);return(h?h+'h ':'')+m+'m'};
const NAV=[['companies','Companies'],['scope','Scope Management'],['hosts','HTTP Services'],['scan','Scan Status'],['signals','Signals'],['notif','Notifications'],['settings','Settings']];
let TG=[],CO='',SC='',TAB='overview',CUR='',POLL=null,HS=[],HSORT='first_seen';
const toast=m=>{const e=document.createElement('div');e.className='tt';e.textContent=m;$('#toast').append(e);setTimeout(()=>e.remove(),3500)};
function confirmUI(message,title='Please confirm'){return new Promise(resolve=>{$('#dt').textContent=title;$('#db').innerHTML=`<p>${esc(message)}</p><div class="row"><button class="btn bad" id="confirm-yes">Confirm</button><button class="btn" id="confirm-no">Cancel</button></div>`;const dlg=$('#dlg');dlg.showModal();$('#confirm-yes').onclick=()=>{dlg.close();resolve(true)};$('#confirm-no').onclick=()=>{dlg.close();resolve(false)};dlg.oncancel=()=>resolve(false)})}
async function api(p,body){const r=await fetch(p,body?{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(body)}:{cache:'no-store'});const j=await r.json().catch(()=>({}));if(!r.ok)throw new Error(j.message||('HTTP '+r.status));return j}
const ICON={companies:'▦',scope:'◎',hosts:'◉',scan:'◷',signals:'⌁',notif:'♧',settings:'⚙'};
function nav(on){$('#nav').innerHTML=NAV.map(([k,l])=>`<div class="ni ${k===on?'on':''}" onclick="go('${k}')"><span style="width:18px;display:inline-block">${ICON[k]}</span>${l}</div>`).join('')}
function go(v,c,s){if(c!==undefined)CO=c;if(s!==undefined)SC=s;const m={companies:rCompanies,addco:rAddCo,scope:rScope,addex:rAddEx,co:rCo,addt:rAddT,target:rTarget,hosts:rHosts,scan:rScan,signals:rSignals,notif:rNotif,settings:rSettings};nav(['co','addco','addt','target'].includes(v)?'companies':v==='addex'?'scope':v);clearInterval(POLL);POLL=null;CUR=v;TAB=v==='scan'?'dns':v==='target'?'overview':TAB;Promise.resolve(m[v]()).catch(e=>toast(e.message))}
function bc(x){$('#bc').innerHTML=x}
async function sys(){try{const s=await api('/api/system');$('#sys').textContent=`RAM free ${(s.mem_avail/2**30).toFixed(1)} GB | load ${Number(s.load||0).toFixed(1)}`}catch(e){}}

/* Companies and targets */
async function rCompanies(){bc('<b>Companies</b>');const cs=await api('/api/companies');const rows=cs.map(x=>`<tr class="cl" onclick="go('co','${esc(x.company)}')"><td><b>${esc(x.company)}</b></td><td>${x.domains}</td><td>${num(x.subs)}</td><td>${num(x.ips)}</td><td>${fmt(x.created)}</td><td><button class="btn sm">Open</button></td></tr>`).join('');$('#main').innerHTML=`<div class="row"><h2>Companies</h2><span class="sp"></span><button class="btn grn" onclick="go('addco')">+ Add Company</button></div><div class="tw" style="margin-top:24px"><table><thead><tr><th>Company</th><th>Domains</th><th>Subdomains</th><th>IPs</th><th>Created</th><th></th></tr></thead><tbody>${rows||'<tr><td colspan="6" class="mut" style="text-align:center">No companies yet.</td></tr>'}</tbody></table></div>`}
async function rAddCo(){bc('Companies / <b>Add Company</b>');const cs=await api('/api/companies');$('#main').innerHTML=`<h2>Add Company</h2><div class="card" style="max-width:600px;margin-top:20px"><label>Name *</label><input class="in" id="n" style="width:100%;margin:8px 0 16px"><label>Parent company (optional)</label><select id="parent" style="width:100%;margin:8px 0 16px"><option value="">Tier 1 / Main company</option>${cs.map(x=>`<option value="${esc(x.company)}">Tier ${x.tier||1} · ${esc(x.company)}</option>`).join('')}</select><div class="row"><button class="btn grn" onclick="subCo()">Create</button><button class="btn" onclick="go('companies')">Cancel</button></div></div>`}
async function subCo(){const n=$('#n').value.trim();if(!n)return toast('Name required');const j=await api('/api/create_company',{company:n,parent:$('#parent').value});toast(j.message);if(j.ok)go('companies')}
async function rCo(){const T=await api('/api/targets');if(CUR!=='co')return;TG=T;const ts=TG.filter(t=>t.company===CO);bc(`Companies / <b>${esc(CO)}</b>`);const badge=t=>!t.running?'<span class="pill">Stopped</span>':t.state==='queued'?'<span class="pill y">Queued</span>':t.state==='sleeping'?'<span class="pill b">Sleeping</span>':t.state==='running'?'<span class="pill g">Running</span>':t.state==='error'?'<span class="pill r">Error</span>':`<span class="pill g">${esc(t.state)}</span>`;
$('#main').innerHTML=`<div class="row"><h2>${esc(CO)}</h2><span class="sp"></span><button class="btn grn" onclick="go('addt')">+ Add Domain</button><button class="btn grn" onclick="startAll()">Start All</button><button class="btn bad" onclick="delCo()">Delete Company</button></div><div class="tw" style="margin-top:24px"><table><thead><tr><th>Scope</th><th>Cycle / Wordlist</th><th>Subdomains</th><th>IPs</th><th>Status</th><th>Actions</th></tr></thead><tbody>${ts.map(t=>`<tr><td class="mono">${esc(t.scope)}</td><td><span class="pill">#${t.cycle||0}</span> ${(t.wordlists||[]).map(x=>`<span class="chip">${esc(x)}</span>`).join('')||'<span class="mut">passive only</span>'}</td><td>${num(t.subs)}</td><td>${num(t.ips)}</td><td>${badge(t)}</td><td class="row">${t.running?`<button class="btn sm bad" onclick="ctl('stop','${esc(t.scope)}')">Stop</button>`:`<button class="btn sm grn" onclick="ctl('start','${esc(t.scope)}')">Resume</button><button class="btn sm" onclick="ctl('reset','${esc(t.scope)}')">Reset cycle</button>`}<button class="btn sm" onclick="go('target','${esc(CO)}','${esc(t.domain)}')">View</button><button class="btn sm" onclick='editTarget(${JSON.stringify(t.domain)},${JSON.stringify(t.scope)},${JSON.stringify(t.wordlists||[])})'>Edit</button><button class="btn sm bad" onclick="delTarget('${esc(t.domain)}')">Delete</button></td></tr>`).join('')||'<tr><td colspan="6" class="mut" style="text-align:center">No domains.</td></tr>'}</tbody></table></div>`}
async function ctl(action,scope){const j=await api('/api/control',{company:CO,scope,action});toast(j.message);setTimeout(rCo,900)}
async function delCo(){if(!await confirmUI('Delete '+CO+', every child company, archives and recon data?'))return;const j=await api('/api/delete_company',{company:CO});toast(j.message);if(j.ok)go('companies')}
async function delTarget(domain){if(!await confirmUI('Delete target '+domain+' and its data?'))return;const j=await api('/api/delete_target',{company:CO,domain});toast(j.message);if(j.ok)rCo()}
function editTarget(domain,oldScope,lists=[]){$('#dt').textContent='Edit scope';$('#db').innerHTML=`<label>Scope</label><input class="in" id="edit-scope" value="${esc(oldScope)}" style="width:100%;margin:8px 0 14px"><label>DNS brute-force wordlists</label>${wordlistChecks(lists)}<div class="row" style="margin-top:16px"><button class="btn pri" id="save-target">Save</button></div>`;$('#dlg').showModal();$('#save-target').onclick=async()=>{const j=await api('/api/edit_target',{company:CO,old_domain:domain,new_scope:$('#edit-scope').value,wordlists:selectedWordlists()});$('#dlg').close();toast(j.message);if(j.ok)rCo()}}
async function startAll(){const ts=TG.filter(t=>t.company===CO&&!t.running);if(!ts.length)return toast('All targets are already running.');if(!await confirmUI(`Start ${ts.length} targets?`))return;for(const t of ts)await api('/api/control',{company:CO,scope:t.scope,action:'start'});toast('Started all targets');setTimeout(rCo,1200)}
const wordlistChecks=(selected=[])=>`<div class="row" style="margin:8px 0 16px">${['small','medium','large'].map(x=>`<label class="pill"><input type="checkbox" class="wl" value="${x}" ${selected.includes(x)?'checked':''}> ${x}</label>`).join('')}</div>`;
const selectedWordlists=()=>[...document.querySelectorAll('.wl:checked')].map(x=>x.value);
function rAddT(){bc(`Companies / ${esc(CO)} / <b>Add Domain</b>`);$('#main').innerHTML=`<h2>Add Domain to ${esc(CO)}</h2><div class="card" style="max-width:600px;margin-top:20px"><label>Scope *</label><input class="in" id="s" style="width:100%;margin:8px 0" placeholder="asana.biz or *asana.biz"><p class="mut small"><code>*asana.biz</code>, <code>*.asana.biz</code> and <code>.asana.biz</code> are normalized to <code>*.asana.biz</code>.</p><label>DNS brute-force wordlists (round-robin per cycle)</label>${wordlistChecks()}<div class="row"><button class="btn grn" onclick="subT()">Add &amp; Start</button><button class="btn" onclick="go('co')">Cancel</button></div></div>`}
async function subT(){const scope=$('#s').value.trim().toLowerCase();if(!scope)return;const j=await api('/api/add_target',{company:CO,scope,wordlists:selectedWordlists()});toast(j.message);if(j.ok)go('co')}

/* Target detail */
async function rTarget(){bc(`Companies / ${esc(CO)} / <b>${esc(SC)}</b>`);const tabs=[['overview','Overview'],['hosts','HTTP Services'],['signals','Signals']];$('#main').innerHTML=`<div class="tabs">${tabs.map(([k,l])=>`<div class="tab ${TAB===k?'on':''}" onclick="TAB='${k}';rTarget()">${l}</div>`).join('')}</div><div id="tview"><div class="mut">Loading...</div></div>`;try{const D=await api(`/api/data?c=${encodeURIComponent(CO)}&d=${encodeURIComponent(SC)}`);if(TAB==='overview'){$('#tview').innerHTML=`<div class="grid">${[['Subdomains',D.all],['HTTP services (cumulative)',D.urls],['IPs',D.ipcount],['Runs retained',D.runs]].map(([l,v])=>`<div class="card"><div class="mut" style="font-size:11px;text-transform:uppercase">${l}</div><div style="font-size:24px;font-weight:600">${num(v)}</div></div>`).join('')}</div><div class="row"><button class="btn" onclick="go('co')">Back</button></div>`;
}else if(TAB==='hosts'){$('#tview').innerHTML=`<div class="row" style="margin-bottom:12px"><b>All unique HTTPX services from every cycle</b><span class="sp"></span><button class="btn" onclick="copyTargetHosts()">Copy URLs</button></div><div class="tw"><table><thead><tr><th>Service</th><th>Status</th><th>Title</th><th>Technologies</th></tr></thead><tbody>${D.hosts.map(h=>`<tr><td><a class="mono" href="${esc(h.url)}" target="_blank" rel="noopener">${esc(h.url)}</a><br><span class="mut" style="font-size:11px">${esc(h.host)} · ${esc(h.port||'default')}</span></td><td><span class="pill">${h.status||'-'}</span></td><td>${esc(h.title)}</td><td>${(h.tech||[]).map(t=>`<span class="chip">${esc(t)}</span>`).join('')}</td></tr>`).join('')||'<tr><td colspan="4" class="mut" style="text-align:center">No HTTPX records.</td></tr>'}</tbody></table></div><div class="row" style="margin-top:20px"><button class="btn" onclick="go('co')">Back</button></div>`;window._TH=D.hosts;
}else if(TAB==='signals'){$('#tview').innerHTML=`<div class="tw"><table><thead><tr><th>Time</th><th>Severity</th><th>Type</th><th>Target</th></tr></thead><tbody>${D.events.map(e=>`<tr><td>${fmt(e.ts)}</td><td><span class="pill ${{CRITICAL:'r',HIGH:'o',MEDIUM:'y',LOW:'b'}[e.sev]||''}">${esc(e.sev)}</span></td><td>${esc(e.title||e.type)}</td><td class="mono">${esc(e.target)}</td></tr>`).join('')||'<tr><td colspan="4" class="mut" style="text-align:center">No signals.</td></tr>'}</tbody></table></div><div class="row" style="margin-top:20px"><button class="btn" onclick="go('co')">Back</button></div>`;}}
catch(e){$('#tview').innerHTML=`<div class="card">Error: ${esc(e.message)}</div>`}}
function copyTargetHosts(){navigator.clipboard.writeText((window._TH||[]).map(h=>h.url).join('\n')).then(()=>toast('Copied '+(window._TH||[]).length+' HTTPX URLs'))}

/* Scope management */
async function rScope(){bc('<b>Scope Management</b>');$('#main').innerHTML=`<div class="row"><h2>Scope Management</h2><span class="sp"></span><button class="btn grn" onclick="go('addex')">+ Add Exclusion</button></div><p class="mut">Out-of-scope regexes per company. Matching subdomains are skipped by the engine on the next cycle.</p><div class="tw"><table><thead><tr><th>Company</th><th>Pattern</th><th>Created</th><th>Actions</th></tr></thead><tbody id="tb"></tbody></table></div>`;const d=await api('/api/exclusions');window._EX=d;$('#tb').innerHTML=d.map((x,i)=>`<tr><td>${esc(x.company)}</td><td class="mono">${esc(x.regex)}</td><td>${fmt(x.created)}</td><td><button class="btn sm bad" onclick="delEx(${i})">Delete</button></td></tr>`).join('')||'<tr><td colspan="4" class="mut" style="text-align:center">No exclusions defined yet.</td></tr>'}
async function delEx(i){const x=window._EX[i];if(!await confirmUI('Delete this exclusion?'))return;await api('/api/del_exclusion',{company:x.company,regex:x.regex});rScope()}
async function rAddEx(){bc('Scope Management / <b>Add Exclusion</b>');const cs=(await api('/api/companies')).map(x=>x.company);$('#main').innerHTML=`<h2>Add Scope Exclusion</h2><div class="card" style="max-width:640px;margin-top:20px"><label>Company *</label><select id="ec" style="width:100%;margin:8px 0 16px"><option value="">---------</option>${cs.map(c=>`<option>${esc(c)}</option>`).join('')}</select><label>Exclusion regex *</label><input class="in" id="er" style="width:100%;margin:8px 0" placeholder="e.g. ^x-[a-z]{2}-.*\\.example\\.com$"><p class="mut" style="font-size:12px">Case-insensitive regex matched against the full FQDN.</p><div class="row"><button class="btn grn" onclick="subEx()">Add Exclusion</button><button class="btn" onclick="go('scope')">Cancel</button></div></div>`}
async function subEx(){const c=$('#ec').value,r=$('#er').value.trim();if(!c||!r)return toast('Fill both fields');const j=await api('/api/add_exclusion',{company:c,regex:r});toast(j.message);if(j.ok)go('scope')}

/* Global HTTPX services */
async function rHosts(){bc('<b>HTTP Services</b>');$('#main').innerHTML=`<div class="row"><h2>HTTP Services</h2><span class="sp"></span><button class="btn" id="cp" onclick="copyAll()">Copy All</button></div><div class="bar"><select id="fc" onchange="fH()"><option value="">All Companies</option></select><select id="fa" onchange="fH()"><option value="">All Scopes</option></select><select id="fl" onchange="fH()"><option value="">Live + Offline</option><option value="1">Live</option><option value="0">Offline</option></select><select id="fs" onchange="fH()"><option value="">All Statuses</option><option value="2">2xx Success</option><option value="3">3xx Redirect</option><option value="4">4xx Client error</option><option value="5">5xx Server error</option><option value="0">No response</option></select><select id="fd" onchange="fH()"><option value="">Any CDN</option></select><input class="in" id="fq" placeholder="Search URL / title / tech" oninput="fH()" style="min-width:220px"><span class="sp"></span><button class="btn pri" onclick="fH()">Filter</button></div><div class="row mut" style="margin-bottom:12px">Sort by:${[['first_seen','First Seen'],['last_seen','Last Seen'],['alive','Alive'],['status','Status']].map(([k,l])=>`<button class="btn sm" data-s="${k}" onclick="HSORT='${k}';fH()">${l}</button>`).join('')}</div><div class="tw"><table><thead><tr><th>Service</th><th>Status</th><th>Live</th><th>Title</th><th>Technologies</th><th>CDN</th><th>First seen</th></tr></thead><tbody id="tb"><tr><td colspan="7" class="mut">Loading...</td></tr></tbody></table></div>`;const g=await api('/api/hosts');HS=g.hosts;const opt=(id,a)=>$('#'+id).innerHTML+=[...new Set(a)].filter(Boolean).sort().map(x=>`<option>${esc(x)}</option>`).join('');opt('fc',HS.map(h=>h.company));opt('fa',HS.map(h=>h.domain));opt('fd',HS.map(h=>h.cdn).filter(x=>x!=='-'));fH()}
const scls=c=>c>=200&&c<300?'g':c>=300&&c<400?'b':c>=400&&c<500?'y':c>=500?'r':'';
function fH(){const v=id=>$('#'+id).value,q=v('fq').toLowerCase();let a=HS.filter(h=>(!v('fc')||h.company===v('fc'))&&(!v('fa')||h.domain===v('fa'))&&(!v('fs')||String(Math.floor((h.status||0)/100))===v('fs'))&&(!v('fd')||h.cdn===v('fd'))&&(v('fl')===''||(v('fl')==='1')===(h.status>0))&&(!q||(h.url+h.title+(h.tech||[]).join(' ')).toLowerCase().includes(q)));const sort={first_seen:(x,y)=>x.first_seen-y.first_seen,last_seen:(x,y)=>y.first_seen-x.first_seen,alive:(x,y)=>(y.status>0)-(x.status>0),status:(x,y)=>x.status-y.status};a.sort(sort[HSORT]);window._HF=a;$('#cp').textContent=`Copy All (${a.length})`;document.querySelectorAll('[data-s]').forEach(b=>b.classList.toggle('pri',b.dataset.s===HSORT));$('#tb').innerHTML=a.slice(0,1500).map(h=>`<tr><td><a href="${esc(h.url)}" target="_blank" rel="noopener" class="mono">${esc(h.url)}</a><br><span class="mut" style="font-size:11px">${esc(h.company)} · ${esc(h.domain)}</span></td><td><span class="pill ${scls(h.status)}">${h.status||'-'}</span></td><td>${h.status>0?'<span class="live-badge">Live</span>':'<span class="pill">Offline</span>'}</td><td>${esc(h.title)||'—'}</td><td>${(h.tech||[]).slice(0,3).map(t=>`<span class="chip">${esc(t)}</span>`).join('')}${(h.tech||[]).length>3?`<span class="mut"> +${h.tech.length-3}</span>`:''}</td><td>${esc(h.cdn)}</td><td class="mut">${fmt(h.first_seen)}</td></tr>`).join('')||'<tr><td colspan="7" class="mut" style="text-align:center">No matches.</td></tr>'}
function copyAll(){navigator.clipboard.writeText((window._HF||[]).map(h=>h.url).join('\n')).then(()=>toast('Copied '+(window._HF||[]).length+' URLs'))}

/* Scan status */
async function rScan(){bc('<b>Scan Status</b>');$('#main').innerHTML=`<h2>Scan Status</h2><p class="mut">Live engine state and next-run timing across every company.</p><div class="card"><div class="tabs">${[['engine','Engine'],['net','Network Assets']].map(([k,l])=>`<div class="tab ${TAB===k?'on':''}" onclick="TAB='${k}';rScan()">${l}</div>`).join('')}</div><div id="sb"></div></div>`;const d=await api('/api/scan_status');if(CUR!=='scan')return;if(TAB==='engine')$('#sb').innerHTML=`<table><thead><tr><th>Scope</th><th>State</th><th>Stage</th><th>Progress</th><th>Cycle</th><th>Next run</th></tr></thead><tbody>${d.map(s=>{const p=s.total&&s.idx!==undefined&&s.idx>=0?Math.round((s.idx+1)/s.total*100):0;const next=s.state==='sleeping'&&s.next_run?(s.next_run*1000<Date.now()?'<span class="pill g">Due now</span>':ago(s.next_run)):'-';const cls=s.state==='running'?'g':s.state==='queued'?'y':s.state==='sleeping'?'b':s.state==='error'?'r':'';const prog=['running','queued'].includes(s.state)?`<div class="prog"><i style="width:${p}%"></i></div> <span class="mut">${p}%</span>`:'-';return`<tr><td class="mono">${esc(s.company)} · ${esc(s.scope)}</td><td><span class="pill ${cls}">${esc(s.state||'idle')}</span></td><td>${esc(s.stage||s.detail||'-')}${s.error?`<br><span class="CRITICAL">${esc(s.error)}</span>`:''}</td><td>${prog}</td><td>${s.cycle||0}</td><td>${next}</td></tr>`}).join('')}</tbody></table>`;else{const by={};d.forEach(s=>(s.cidrs||[]).forEach(c=>(by[s.company]=by[s.company]||new Set()).add(c)));$('#sb').innerHTML=Object.keys(by).map(c=>`<h3>${esc(c)} <span class="mut">${by[c].size} CIDR</span></h3><table><tbody>${[...by[c]].sort().map(x=>`<tr><td class="mono">${esc(x)}</td></tr>`).join('')}</tbody></table>`).join('')||'<div class="mut">No CIDRs yet (needs asnmap installed).</div>'}if(!POLL)POLL=setInterval(()=>{if(CUR==='scan'&&!document.hidden)rScan()},30000)}

/* Signals */
async function rSignals(){bc('<b>Signals</b>');$('#main').innerHTML=`<div class="row"><h2>Signals</h2><span class="sp"></span><button class="btn grn" onclick="rSignals()">Refresh</button></div><div class="bar" id="sv"></div><div class="bar"><select id="gc" onchange="fS()"><option value="">All Companies</option></select><select id="gs" onchange="fS()"><option value="">All Statuses</option><option value="new">New</option><option value="resolved">Resolved</option></select><select id="gv" onchange="fS()"><option value="">Severity</option>${['CRITICAL','HIGH','MEDIUM','LOW'].map(x=>`<option>${x}</option>`).join('')}</select><select id="gt" onchange="fS()"><option value="">Signal Type</option></select><input class="in" id="gq" placeholder="Search target" oninput="fS()"><span class="sp"></span><label style="font-size:12px"><input type="checkbox" id="show-muted" onchange="fS()"> Show Muted</label><button class="btn pri" onclick="fS()">Filter</button></div><div class="tw"><table><thead><tr><th></th><th>Time</th><th>Severity</th><th>Signal</th><th>Target</th><th></th></tr></thead><tbody id="tb"></tbody></table></div>`;const g=await api('/api/signals');window._SG=g.events;const sc={CRITICAL:0,HIGH:0,MEDIUM:0,LOW:0};g.events.forEach(e=>{if(!e.resolved&&sc[e.sev]!==undefined)sc[e.sev]++});$('#sv').innerHTML='<span class="mut">Open signals:</span>'+Object.entries(sc).map(([k,v])=>`<span class="pill ${{CRITICAL:'r',HIGH:'o',MEDIUM:'y',LOW:'b'}[k]}">${k} ${num(v)}</span>`).join('');const opt=(id,a)=>$('#'+id).innerHTML+=[...new Set(a)].sort().map(x=>`<option>${esc(x)}</option>`).join('');opt('gc',g.events.map(e=>e.company));opt('gt',g.events.map(e=>e.type));fS()}
function fS(){if(!window._SG)return;const v=id=>$('#'+id).value,q=v('gq').toLowerCase(),showMuted=$('#show-muted').checked;const a=window._SG.filter(e=>{if(!showMuted&&e.muted)return false;return(!v('gc')||e.company===v('gc'))&&(!v('gv')||e.sev===v('gv'))&&(!v('gt')||e.type===v('gt'))&&(!v('gs')||(v('gs')==='resolved')===!!e.resolved)&&(!q||String(e.target).toLowerCase().includes(q))});window._SF=a;$('#tb').innerHTML=a.slice(0,600).map((e,i)=>`<tr class="${e.muted?'muted-row':''}"><td><span class="chk" onclick="resolve(${i})">${e.resolved?'✓':''}</span></td><td class="mono mut">${fmt(e.ts)}</td><td><span class="pill ${{CRITICAL:'r',HIGH:'o',MEDIUM:'y',LOW:'b'}[e.sev]||''}">${esc(e.sev)}</span></td><td>${esc(e.title||e.type)} ${e.muted?'<span class="pill r">Muted</span>':''}</td><td><span class="mono">${esc(e.target)}</span><br><span class="mut" style="font-size:11px">${esc(e.company)} · ${esc(e.domain)}</span></td><td><button class="btn sm" onclick="sigDet(${i})">Details</button></td></tr>`).join('')||'<tr><td colspan="6" class="mut" style="text-align:center">No signals.</td></tr>'}
async function resolve(i){const e=window._SF[i];e.resolved=!e.resolved;await api('/api/resolve',{id:e.id,resolved:e.resolved});fS()}
function sigDet(i){const e=window._SF[i];$('#dt').innerHTML=`<span class="pill">${esc(e.sev)}</span> ${esc(e.title||e.type)}`;$('#db').innerHTML=`<div class="mut" style="font-size:12px;margin-bottom:12px"><b>Target:</b> ${esc(e.target)} | <b>Company:</b> ${esc(e.company)} | <b>Time:</b> ${fmt(e.ts)}</div><pre class="box">${esc(e.detail||'No details')}</pre>`;$('#dlg').showModal()}

/* Telegram notifications */
const TYPES={new_asset:'new asset discovered',new_ip:'new IP addresses',new_service:'new HTTP service detected',http_change:'HTTP meaningful change',takeover:'takeover candidate',js_changed:'JavaScript changed'};
async function rNotif(){bc('<b>Notifications</b>');const d=await api('/api/prefs');$('#main').innerHTML=`<h2>Notifications</h2><div class="card" style="margin:20px 0"><h3>Telegram</h3>${d.telegram?`<span class="pill g">Configured</span> <span class="mut">~/.recon_env updated ${fmt(d.telegram_since)}</span>`:'<span class="pill r">Not configured</span> <span class="mut">Set TELEGRAM_BOT_TOKEN and CHAT_ID in ~/.recon_env</span>'}<p class="mut" style="font-size:12px;margin:10px 0 0">Severity findings are grouped into one Telegram message per cycle.</p></div><div class="card"><div class="row"><h3 style="margin:0">Notification Preferences</h3><span class="sp"></span><button class="btn grn" onclick="savePrefs()">Save</button></div><p class="mut" style="font-size:12px;margin:8px 0 16px">The minimum severity controls which signals are delivered to Telegram and shown in the Signals tab.</p><table><thead><tr><th>Signal type</th><th>Minimum severity</th><th>Enabled</th></tr></thead><tbody>${Object.keys(TYPES).map(t=>{const p=d.prefs[t]||{sev:'MEDIUM',enabled:true};return`<tr><td>${TYPES[t]}</td><td><select data-t="${t}" class="ps">${['INFO','LOW','MEDIUM','HIGH','CRITICAL'].map(s=>`<option ${s===p.sev?'selected':''}>${s}</option>`).join('')}</select></td><td><input type="checkbox" class="pe" data-t="${t}" ${p.enabled?'checked':''}></td></tr>`}).join('')}</tbody></table></div>`}
async function savePrefs(){const prefs={};document.querySelectorAll('.ps').forEach(s=>prefs[s.dataset.t]={sev:s.value,enabled:document.querySelector(`.pe[data-t="${s.dataset.t}"]`).checked});const j=await api('/api/prefs',{prefs});toast(j.message)}
async function rSettings(){bc('<b>Settings</b>');const d=await api('/api/settings');$('#main').innerHTML=`<h2>Settings</h2><div class="grid"><section class="card"><h3>Account</h3><input class="in" id="set-user" value="${esc(d.username)}" placeholder="Username" style="width:100%;margin:5px 0"><input class="in" id="set-current" type="password" placeholder="Current password" style="width:100%;margin:5px 0"><input class="in" id="set-pass" type="password" placeholder="New password (optional)" style="width:100%;margin:5px 0"><button class="btn pri" onclick="saveAccount()">Save account</button></section><section class="card"><h3>Telegram & GitHub</h3><input class="in" id="set-tg" type="password" placeholder="Telegram bot token (leave blank to keep)" style="width:100%;margin:5px 0"><input class="in" id="set-chat" placeholder="Telegram chat ID" style="width:100%;margin:5px 0"><input class="in" id="set-repo" value="${esc(d.github_repo||'')}" placeholder="https://github.com/owner/private-repo.git" style="width:100%;margin:5px 0"><input class="in" id="set-gh" type="password" placeholder="GitHub token ${d.github_token_set?'(configured)':''}" style="width:100%;margin:5px 0"><button class="btn pri" onclick="saveIntegrations()">Save integrations</button></section></div><div class="card"><h3>Active devices</h3><div class="tw"><table><thead><tr><th>IP</th><th>Browser</th><th>Last seen</th><th>Status</th><th></th></tr></thead><tbody>${d.devices.map(x=>`<tr><td class="mono">${esc(x.ip)}</td><td>${esc(x.user_agent||'').slice(0,80)}</td><td>${fmt(x.last_seen)}</td><td><span class="pill ${x.approved?'g':'y'}">${x.approved?'Approved':'Pending'}</span></td><td><button class="btn sm" onclick="deviceAction('${esc(x.id)}','${x.approved?'revoke':'approve'}')">${x.approved?'Revoke':'Approve'}</button></td></tr>`).join('')||emptyRow(5,'No devices recorded.')}</tbody></table></div></div>`}
async function saveAccount(){const j=await api('/api/settings',{username:$('#set-user').value,current_password:$('#set-current').value,new_password:$('#set-pass').value});toast(j.message)}
async function saveIntegrations(){const data={github_repo:$('#set-repo').value};if($('#set-gh').value)data.github_token=$('#set-gh').value;if($('#set-tg').value)data.telegram_token=$('#set-tg').value;if($('#set-chat').value)data.telegram_chat_id=$('#set-chat').value;const j=await api('/api/settings',data);toast(j.message)}
async function deviceAction(id,device_action){const j=await api('/api/settings',{device_id:id,device_action});toast(j.message);rSettings()}
const renderSettingsBase=rSettings;rSettings=async function(){await renderSettingsBase();const box=document.querySelector('#main .grid section:nth-child(2)');box.insertAdjacentHTML('beforeend',`<hr style="border-color:#292929"><input class="in" id="commit-message" value="Update FELIX-764" style="width:100%;margin:5px 0"><button class="btn" onclick="githubCommit()">Commit &amp; push</button>`)}
async function githubCommit(){if(!await confirmUI('Commit all project changes and push them to the configured private repository?'))return;const j=await api('/api/github_commit',{message:$('#commit-message').value});toast(j.message)}
async function logout(){await api('/api/logout',{});location='/login'}
rCompanies=async function(){bc('<b>Companies</b>');const cs=await api('/api/companies');const rows=cs.sort((a,b)=>(a.tier-b.tier)||a.company.localeCompare(b.company)).map(x=>`<tr class="cl" onclick="go('co','${esc(x.company)}')"><td style="padding-left:${10+(x.tier-1)*24}px"><span class="pill">Tier ${x.tier||1}</span> <b>${esc(x.company)}</b>${x.parent?`<div class="mut small">child of ${esc(x.parent)}</div>`:''}</td><td>${x.domains}</td><td>${num(x.subs)}</td><td>${num(x.ips)}</td><td><button class="btn sm">Open</button></td></tr>`).join('');$('#main').innerHTML=`<div class="row page-heading"><h2>Companies</h2><span class="sp"></span><button class="btn grn" onclick="go('addco')">+ Add Company</button></div><div class="tw"><table><thead><tr><th>Company hierarchy</th><th>Domains</th><th>Subdomains</th><th>IPs</th><th></th></tr></thead><tbody>${rows||emptyRow(5,'No companies yet.')}</tbody></table></div>`}
rScope=async function(){bc('<b>Scope Management</b>');const [cs,ts,ex]=await Promise.all([api('/api/companies'),api('/api/targets'),api('/api/exclusions')]);window._EX=ex;const rows=cs.sort((a,b)=>(a.tier-b.tier)||a.company.localeCompare(b.company)).flatMap(c=>{const own=ts.filter(t=>t.company===c.company);return own.map((t,i)=>`<tr><td style="padding-left:${10+(c.tier-1)*20}px">${i===0?`<span class="pill">Tier ${c.tier}</span> <b>${esc(c.company)}</b>`:''}</td><td class="mono">${esc(t.scope)}</td><td>${(t.wordlists||[]).map(x=>`<span class="chip">${esc(x)}</span>`).join('')||'<span class="mut">passive</span>'}</td><td><button class="btn sm" onclick='CO=${JSON.stringify(c.company)};editTarget(${JSON.stringify(t.domain)},${JSON.stringify(t.scope)},${JSON.stringify(t.wordlists||[])})'>Edit</button></td></tr>`)}).join('');$('#main').innerHTML=`<div class="row page-heading"><h2>Scope Management</h2><span class="sp"></span><button class="btn" onclick="go('addex')">+ Add Exclusion</button></div><div class="tw"><table><thead><tr><th>Company hierarchy</th><th>Scope</th><th>Wordlists</th><th></th></tr></thead><tbody>${rows||emptyRow(4,'No scopes.')}</tbody></table></div><section class="card company-section"><h3>Exclusions</h3><table><tbody>${ex.map((x,i)=>`<tr><td>${esc(x.company)}</td><td class="mono">${esc(x.regex)}</td><td><button class="btn sm bad" onclick="delEx(${i})">Delete</button></td></tr>`).join('')||emptyRow(3,'No exclusions.')}</tbody></table></section>`}
async function copyText(text){try{await navigator.clipboard.writeText(text)}catch(_){const area=document.createElement('textarea');area.value=text;area.style.position='fixed';area.style.opacity='0';document.body.append(area);area.select();if(!document.execCommand('copy'))throw new Error('Clipboard permission denied');area.remove()}}
copyTargetHosts=async function(){const rows=window._TH||[];await copyText(rows.map(x=>x.url).join('\n'));toast(`Copied ${num(rows.length)} URLs`)}
copyAll=async function(){const value=id=>$('#'+id)?.value||'';let offset=0,urls=[];while(offset<50000){const d=await api('/api/hosts?'+queryString({offset,limit:500,c:value('fc'),d:value('fa'),live:value('fl'),status:value('fs'),cdn:value('fd'),q:value('fq'),sort:HSORT}));urls.push(...(d.hosts||[]).map(x=>x.url));offset+=d.hosts?.length||0;if(!d.page?.has_more||!d.hosts?.length)break}await copyText([...new Set(urls)].join('\n'));toast(`Copied ${num(urls.length)} filtered URLs`)}
rScan=async function(){bc('<b>Scan Status</b>');const tabs=[['dns','DNS'],['http','HTTP'],['brute','DNS Brute-Force'],['net','Network Assets']];$('#main').innerHTML=`<h2>Scan Status</h2><p class="mut">Live pending/running state, cycle and selected wordlist across every company.</p><div class="card"><div class="tabs">${tabs.map(([k,l])=>`<div class="tab ${TAB===k?'on':''}" onclick="TAB='${k}';rScan()">${l}</div>`).join('')}</div><div id="sb"><div class="empty">Loading…</div></div></div>`;const d=await api('/api/scan_status');if(CUR!=='scan')return;const state=s=>`<span class="pill ${s.running?'g':''}">${esc(s.state||'stopped')}</span>`;if(TAB==='net'){const groups={};d.forEach(s=>(groups[s.company]=groups[s.company]||[]).push(...(s.network_assets||[])));$('#sb').innerHTML=Object.entries(groups).map(([c,items])=>`<h3>${esc(c)} <span class="mut">${items.length} assets</span></h3><table><thead><tr><th>Asset</th><th>Type</th><th>Status</th><th>Related retained IPs</th></tr></thead><tbody>${items.map(a=>`<tr><td class="mono">${esc(a.value)}</td><td>${esc(a.type)}</td><td>${esc(a.status||'queued')}</td><td>${num((a.discovered_ips||[]).length)}</td></tr>`).join('')||emptyRow(4,'No network assets.')}</tbody></table>`).join('')||'<div class="empty">No network assets.</div>'}else{const rows=d.filter(s=>TAB!=='brute'||(s.wordlists||[]).length).map(s=>`<tr><td><b>${esc(s.company)}</b><div class="mono mut">${esc(s.scope)}</div></td><td>${state(s)}</td><td>${esc(s.stage||s.detail||'-')}</td><td><span class="pill">Cycle ${s.cycle||0}</span></td><td>${TAB==='brute'?`<b>${esc(s.wordlist||'waiting')}</b><div class="mut">${(s.wordlists||[]).map(esc).join(' → ')}</div>`:'—'}</td><td>${s.next_run?ago(s.next_run):'—'}</td></tr>`).join('');$('#sb').innerHTML=`<table><thead><tr><th>Scope</th><th>State</th><th>Stage</th><th>Cycle</th><th>Wordlist</th><th>Next eligible</th></tr></thead><tbody>${rows||emptyRow(6,TAB==='brute'?'No DNS brute-force enabled for your companies.':'No scopes.')}</tbody></table>`}if(!POLL)POLL=setInterval(()=>{if(CUR==='scan'&&!document.hidden)rScan()},30000)}

setInterval(()=>$('#clock').textContent=new Date().toISOString().slice(11,19)+' UTC',1000);sys();setInterval(()=>{if(!document.hidden)sys()},60000);
</script>
<script>
/* History and detail views. This script is embedded in panel.py at release. */
const DETAIL = {route: {}, generation: 0, signalRows: [], selected: new Set()};
const severityClass = {CRITICAL: 'r', HIGH: 'o', MEDIUM: 'y', LOW: 'b', INFO: ''};
const severityList = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO'];
const queryString = values => new URLSearchParams(Object.entries(values).filter(([, v]) => v !== undefined && v !== null)).toString();
const viewURL = (view, values = {}) => '#' + view + (Object.keys(values).length ? '?' + queryString(values) : '');
const liveBadge = (live, label = '') => `<span class="pill ${live === true ? 'g' : ''}">${esc(label)}${label ? ' ' : ''}${live === true ? 'Live' : live === false ? 'Offline' : 'Unknown'}</span>`;
const severityBadge = sev => `<span class="pill ${severityClass[sev] || ''}">${esc(sev || 'INFO')}</span>`;
const statusBadge = status => `<span class="pill ${scls(Number(status))}">${Number(status) || '—'}</span>`;
const safeExternal = raw => {
    try { const value = new URL(raw); return ['http:', 'https:'].includes(value.protocol) ? value.href : ''; }
    catch (_) { return ''; }
};
const externalLink = raw => safeExternal(raw) ? `<a class="external" href="${esc(safeExternal(raw))}" target="_blank" rel="noopener noreferrer" aria-label="Open external URL" title="Open external URL">↗</a>` : '';
const hostLink = (host, company = CO, domain = SC) => `<a class="mono" href="${esc(viewURL('subdomain', {c: company, d: domain, h: host}))}">${esc(host)}</a>`;
const serviceLink = h => `<a class="mono" href="${esc(viewURL('service', {c: h.company || CO, d: h.domain || SC, u: h.url}))}">${esc(h.url)}</a>`;
const emptyRow = (cols, message) => `<tr><td colspan="${cols}" class="empty">${esc(message)}</td></tr>`;
const historyNote = note => note ? `<p class="history-note">${esc(note)}</p>` : '';
const snapshotTime = item => Number(item.scanned_at || item.ts || item.last_seen || 0);
const newestFirst = items => [...(items || [])].sort((a, b) => snapshotTime(b) - snapshotTime(a));
const PAGE_SIZE = 100;
const LAZY = {observer: null, loading: false, page: null, load: null};
const COMPANY_UI = {domains: [], assets: [], domainRecs: [], networkRecs: [], pages: {}, loading: new Set()};

function watchMore(load) {
    LAZY.observer?.disconnect();
    LAZY.load = load;
    const sentinel = $('#load-more');
    if (!sentinel) return;
    LAZY.observer = new IntersectionObserver(entries => {
        if (entries.some(entry => entry.isIntersecting) && !LAZY.loading && LAZY.page?.has_more) load(false);
    }, {rootMargin: '500px 0px'});
    LAZY.observer.observe(sentinel);
}

function routeTo(view, values = {}) {
    const next = viewURL(view, values);
    if (location.hash === next) renderRoute();
    else location.hash = next;
}

go = function (view, company, domain) {
    const values = {};
    if (company !== undefined) CO = company;
    if (domain !== undefined) SC = domain;
    if (['co', 'addt', 'addasset', 'bulkimport', 'hackerone', 'target', 'service', 'subdomain'].includes(view)) values.c = CO;
    if (view === 'target') { values.d = SC; values.tab = 'overview'; }
    routeTo(view, values);
};

async function renderRoute() {
    const [viewName, rawQuery = ''] = location.hash.slice(1).split('?');
    const view = viewName || 'companies';
    const params = Object.fromEntries(new URLSearchParams(rawQuery));
    if (params.c !== undefined) CO = params.c;
    if (params.d !== undefined) SC = params.d;
    DETAIL.route = {view, ...params};
    DETAIL.generation++;
    LAZY.observer?.disconnect();
    LAZY.page = null;
    const generation = DETAIL.generation;
    clearInterval(POLL);
    POLL = null;
    CUR = view;
    TAB = params.tab || (view === 'scan' ? 'engine' : 'overview');
    nav(['co', 'addco', 'addt', 'addasset', 'bulkimport', 'hackerone', 'target', 'subdomain'].includes(view) ? 'companies' : view === 'service' ? 'hosts' : view === 'addex' ? 'scope' : view);
    const pages = {companies: rCompanies, addco: rAddCo, co: rCo, addt: rAddT, addasset: rAddAsset, bulkimport: rBulkImport, hackerone: rHackerOneImport, target: rTarget, scope: rScope, addex: rAddEx, hosts: rHosts, scan: rScan, signals: rSignals, notif: rNotif, subdomain: rSubdomain, service: rService};
    $('#main').innerHTML = '<div class="card mut">Loading…</div>';
    try { await (pages[view] || rCompanies)(); }
    catch (error) { if (generation !== DETAIL.generation) return; $('#main').innerHTML = `<div class="card"><h3>Unable to load this view</h3><p class="mut">${esc(error.message)}</p><button class="btn" onclick="renderRoute()">Try again</button></div>`; }
}

function detailBreadcrumb(host, service = '') {
    bc(`<a href="#companies">Companies</a> / <a href="${esc(viewURL('co', {c: CO}))}">${esc(CO)}</a> / <a href="${esc(viewURL('target', {c: CO, d: SC}))}">${esc(SC)}</a> / ${service ? hostLink(host) + ' / <b>' + esc(service) + '</b>' : '<b>' + esc(host) + '</b>'}`);
}

function tabLinks(view, values, tabs, active) {
    return `<div class="tabs" role="tablist">${tabs.map(([key, title]) => `<a class="tab ${key === active ? 'on' : ''}" role="tab" aria-selected="${key === active}" href="${esc(viewURL(view, {...values, tab: key}))}">${esc(title)}</a>`).join('')}</div>`;
}

function companyStatusBadges(statuses = {}) {
    return `<div class="status-badges">${[['2xx','g'],['3xx','b'],['4xx','y'],['5xx','r']].map(([key, cls]) => `<span class="pill ${cls}">${key}: ${num(statuses[key])}</span>`).join('')}</div>`;
}

function companyDomainTable(items) {
    return `<div class="tw"><table><thead><tr><th>Domain</th><th>Wordlists</th><th>Subdomains</th><th>HTTP Services</th><th>Last activity</th><th>Actions</th></tr></thead><tbody>${items.map(item => `<tr><td><a class="mono" href="${esc(viewURL('target',{c:CO,d:item.domain,tab:'overview'}))}">${esc(item.scope)}</a></td><td>${(item.wordlists||[]).map(x=>`<span class="chip">${esc(x)}</span>`).join('')||'<span class="mut">passive</span>'}</td><td>${num(item.subdomains)}</td><td>${companyStatusBadges(item.statuses)}</td><td class="mono mut">${fmt(item.last_activity)}</td><td><a class="btn sm" href="${esc(viewURL('target',{c:CO,d:item.domain,tab:'overview'}))}">View</a> <button class="btn sm" onclick='editTarget(${JSON.stringify(item.domain)},${JSON.stringify(item.scope)},${JSON.stringify(item.wordlists||[])})'>Edit</button> ${item.running ? `<button class="btn sm bad" onclick="ctl('stop','${esc(item.scope)}')">Stop</button>` : `<button class="btn sm" onclick="ctl('start','${esc(item.scope)}')">Resume</button> <button class="btn sm" onclick="ctl('reset','${esc(item.scope)}')">Reset</button>`}</td></tr>`).join('') || emptyRow(6, 'No domains yet.')}</tbody></table></div>`;
}

function companyAssetTable(items) {
    return `<div class="tw"><table><thead><tr><th>Type</th><th>Network Asset</th><th>Size</th><th>Status</th><th>Source</th><th>Actions</th></tr></thead><tbody>${items.map(item => `<tr><td><span class="pill ${item.type === 'ASN' ? 'b' : ''}">${esc(item.type)}</span></td><td class="mono">${esc(item.value)}</td><td>${item.ip_count === null || item.ip_count === undefined ? 'Unknown' : num(item.ip_count)}</td><td>${item.too_large ? '<span class="pill asset-warning">Too large · review only</span>' : '<span class="pill g">Active</span>'}</td><td>${esc(item.source || 'manual')}</td><td><button class="btn sm bad" onclick="removeNetworkAsset('${esc(item.id)}')">Delete</button></td></tr>`).join('') || emptyRow(6, 'No network assets added.')}</tbody></table></div>`;
}

function companyRecommendationTable(items, kind) {
    const network = kind === 'network';
    return `<div class="tw"><table><thead><tr><th>Type</th><th>${network ? 'Range / ASN' : 'Suggestion'}</th><th>Matches</th><th>Last seen</th><th>Actions</th></tr></thead><tbody>${items.map(item => `<tr><td><span class="pill ${network ? 'b' : ''}">${esc(item.type)}</span>${item.too_large ? ' <span class="pill asset-warning">Too large</span>' : ''}</td><td class="mono">${esc(item.value)}</td><td>${num(item.matches)}</td><td class="mono mut">${fmt(item.last_seen)}</td><td><button class="btn sm grn" onclick="handleRecommendation('${kind}','${esc(item.id)}','accept')">Accept</button> <button class="btn sm" onclick="handleRecommendation('${kind}','${esc(item.id)}','dismiss')">Dismiss</button></td></tr>`).join('') || emptyRow(5, 'No recommendations.')}</tbody></table></div>`;
}

function recommendationBatchButtons(kind) {
    return `<button class="btn sm grn" onclick="handleLoadedRecommendations('${kind}','accept')">Accept all loaded</button><button class="btn sm" onclick="handleLoadedRecommendations('${kind}','dismiss')">Dismiss all loaded</button>`;
}

rCo = async function () {
    const generation = DETAIL.generation;
    const data = await api('/api/company?' + queryString({c: CO, tab: 'overview', offset: 0, limit: 50}));
    if (generation !== DETAIL.generation) return;
    const overview = data.overview || {};
    COMPANY_UI.domains = data.items || [];
    COMPANY_UI.assets = [];
    COMPANY_UI.domainRecs = [];
    COMPANY_UI.networkRecs = [];
    COMPANY_UI.pages = {domains: data.page || {has_more:false}};
    COMPANY_UI.loading.clear();
    bc(`<a href="#companies">Companies</a> / <b>${esc(CO)}</b>`);
    $('#main').innerHTML = `<div class="row page-heading"><h2>${esc(CO)}</h2><span class="sp"></span><div class="row company-actions"><button class="btn" onclick="go('addt')">+ Add Domain</button><button class="btn" onclick="go('addasset')">+ Add Network Asset</button><button class="btn" onclick="go('bulkimport')">Bulk Upload</button><button class="btn" onclick="go('hackerone')">HackerOne Import</button><button class="btn bad" onclick="delCo()">Delete Company</button></div></div><div class="grid metric-strip">${[['Domains',overview.domains],['HTTP subdomains',overview.subdomains],['HTTP services',overview.services],['IPs',overview.ips],['Network assets',overview.network_assets],['DNS-only observations',overview.dns_only],['Last activity',fmt(overview.last_activity)]].map(([label,value]) => `<div class="card metric"><span class="mut">${label}</span><strong>${typeof value === 'number' ? num(value) : esc(value)}</strong></div>`).join('')}</div><section class="card company-section"><div class="row"><h3>Domains</h3><span class="sp"></span><span class="mut small" id="company-domain-count"></span></div><div class="company-list-scroll" id="company-domains">${companyDomainTable(COMPANY_UI.domains)}</div><div class="section-sentinel" id="company-domains-more">${data.page?.has_more ? `<button class="btn" onclick="loadCompanySection('domains')">Load more</button>` : 'All domains loaded'}</div></section><section class="card company-section"><div class="row"><h3>Network Assets</h3><span class="sp"></span><span class="mut small">Stored as prefixes; never expanded in the panel</span></div><div class="company-list-scroll" id="company-assets"><div class="empty">Not loaded yet.</div></div><div class="section-sentinel" id="company-assets-more"><button class="btn" onclick="loadCompanySection('assets',true)">Load network assets</button></div></section><section class="card company-section"><div class="row"><h3>Wildcard / Domain Recommendations</h3><span class="sp"></span>${recommendationBatchButtons('domain')}</div><p class="resource-note">Accept creates stopped wildcard scopes (for example, target.com becomes *.target.com). Dismiss removes loaded rows and retains only compact IDs so they do not return.</p><div class="company-list-scroll" id="company-domain-recs"><div class="empty">Not loaded yet.</div></div><div class="section-sentinel" id="company-domain-recs-more"><button class="btn" onclick="loadCompanySection('recommendations',true,'domain')">Load recommendations</button></div></section><section class="card company-section"><div class="row"><h3>Network Origin Recommendations</h3><span class="sp"></span>${recommendationBatchButtons('network')}</div><p class="resource-note">Accept only records loaded prefixes. Large CIDRs and ASNs remain review-only. Dismiss stores only compact IDs.</p><div class="company-list-scroll" id="company-network-recs"><div class="empty">Not loaded yet.</div></div><div class="section-sentinel" id="company-network-recs-more"><button class="btn" onclick="loadCompanySection('recommendations',true,'network')">Load recommendations</button></div></section>`;
    renderCompanyDomainCount();
};

function renderCompanyDomainCount() {
    if ($('#company-domain-count')) $('#company-domain-count').textContent = `${num(COMPANY_UI.domains.length)} of ${num(COMPANY_UI.pages.domains?.total)} loaded`;
}

async function loadCompanySection(tab, initial = false, kind = '') {
    const key = tab === 'recommendations' ? kind + 'Recs' : tab;
    if (COMPANY_UI.loading.has(key)) return;
    const pageKey = tab === 'recommendations' ? kind : tab;
    if (!initial && COMPANY_UI.pages[pageKey] && !COMPANY_UI.pages[pageKey].has_more) return;
    COMPANY_UI.loading.add(key);
    try {
        const current = tab === 'domains' ? COMPANY_UI.domains : tab === 'assets' ? COMPANY_UI.assets : kind === 'network' ? COMPANY_UI.networkRecs : COMPANY_UI.domainRecs;
        const data = await api('/api/company?' + queryString({c: CO, tab, kind, offset: initial ? 0 : current.length, limit: 50}));
        const next = initial ? (data.items || []) : [...current, ...(data.items || [])];
        COMPANY_UI.pages[pageKey] = data.page || {has_more:false,total:next.length};
        if (tab === 'domains') { COMPANY_UI.domains = next; $('#company-domains').innerHTML = companyDomainTable(next); renderCompanyDomainCount(); }
        else if (tab === 'assets') { COMPANY_UI.assets = next; $('#company-assets').innerHTML = companyAssetTable(next); }
        else if (kind === 'network') { COMPANY_UI.networkRecs = next; $('#company-network-recs').innerHTML = companyRecommendationTable(next, kind); }
        else { COMPANY_UI.domainRecs = next; $('#company-domain-recs').innerHTML = companyRecommendationTable(next, kind); }
        const sentinel = tab === 'domains' ? $('#company-domains-more') : tab === 'assets' ? $('#company-assets-more') : $('#' + (kind === 'network' ? 'company-network-recs-more' : 'company-domain-recs-more'));
        if (sentinel) sentinel.innerHTML = data.page?.has_more ? `<button class="btn" onclick="loadCompanySection('${tab}',false,'${kind}')">Load more</button>` : 'All rows loaded';
    } catch (error) { toast(error.message); }
    finally { COMPANY_UI.loading.delete(key); }
}

function rAddAsset() {
    bc(`<a href="#companies">Companies</a> / <a href="${esc(viewURL('co',{c:CO}))}">${esc(CO)}</a> / <b>Add Network Asset</b>`);
    $('#main').innerHTML = `<div class="row page-heading"><h2>Add Network Asset to ${esc(CO)}</h2></div><div class="card" style="max-width:720px"><p class="mut">Enter one IPv4/IPv6 address, CIDR range, or ASN.</p><label>IP, CIDR, or ASN *</label><input class="in" id="network-asset" style="width:100%;margin:8px 0" placeholder="8.8.8.0/24, 2001:db8::/32, or AS15169"><p class="resource-note">The prefix is never expanded into database rows. A bounded background check keeps only IPs already observed for this company family; large ranges start in review state while verification runs.</p><div class="row"><button class="btn grn" onclick="submitNetworkAsset()">Add</button><button class="btn" onclick="go('co')">Cancel</button></div></div>`;
}

async function submitNetworkAsset() {
    const asset = $('#network-asset').value.trim();
    if (!asset) return toast('Network asset required');
    const result = await api('/api/add_network_asset',{company:CO,asset});
    toast(result.message);
    if (result.ok) go('co');
}

async function removeNetworkAsset(id) {
    if (!await confirmUI('Delete this network asset?')) return;
    const result = await api('/api/delete_network_asset',{company:CO,id});
    toast(result.message);
    if (result.ok) loadCompanySection('assets', true);
}

function importForm(title, source, help) {
    bc(`<a href="#companies">Companies</a> / <a href="${esc(viewURL('co',{c:CO}))}">${esc(CO)}</a> / <b>${esc(title)}</b>`);
    $('#main').innerHTML = `<div class="row page-heading"><h2>${esc(title)} · ${esc(CO)}</h2></div><div class="card" style="max-width:820px"><p class="mut">${esc(help)}</p><textarea class="import-box" id="import-payload" placeholder="example.com\n*.api.example.com\n192.0.2.0/24\nAS64500"></textarea><p class="resource-note">Maximum 500 unique entries per import. Domains are added stopped; prefixes are not expanded; large networks remain review-only.</p><div class="row"><button class="btn grn" onclick="submitCompanyImport('${source}')">Import</button><button class="btn" onclick="go('co')">Cancel</button></div><div id="import-result" class="mut" style="margin-top:14px"></div></div>`;
}

function rBulkImport() { importForm('Bulk Upload','bulk','Paste one domain, wildcard domain, IP, CIDR, or ASN per line.'); }
function rHackerOneImport() { importForm('HackerOne Import','hackerone','Paste a downloaded HackerOne structured-scope JSON export, or paste asset identifiers one per line.'); }

async function submitCompanyImport(source) {
    const payload = $('#import-payload').value.trim();
    if (!payload) return toast('Paste scope data first');
    const result = await api('/api/import_company',{company:CO,payload,source});
    const report = result.report || {};
    $('#import-result').textContent = `Added ${num(report.domains)} domains and ${num(report.network_assets)} network assets · ${num(report.duplicates)} duplicates · ${num(report.invalid)} invalid`;
    toast(result.message);
}

async function handleRecommendation(kind, id, action) {
    if (action === 'accept') {
        const message = kind === 'domain'
            ? 'Accept this recommendation? It will create a stopped wildcard scope (target.com becomes *.target.com). Scanning will not start automatically.'
            : 'Accept this recommendation? It will only save the network prefix; large ranges remain review-only.';
        if (!await confirmUI(message)) return;
    }
    const result = await api('/api/recommendation',{company:CO,kind,id,action});
    toast(result.message);
    if (result.ok) loadCompanySection('recommendations', true, kind);
}

async function handleLoadedRecommendations(kind, action) {
    const items = kind === 'network' ? COMPANY_UI.networkRecs : COMPANY_UI.domainRecs;
    const ids = items.map(item => item.id).filter(Boolean);
    if (!ids.length) return toast('Load recommendations first');
    const verb = action === 'accept' ? 'Accept' : 'Dismiss';
    const warning = action === 'accept'
        ? `${verb} all ${ids.length} loaded recommendations? Accepted domains become stopped wildcard scopes. Scanning will not start automatically.`
        : `${verb} all ${ids.length} loaded recommendations? Only compact IDs are retained to prevent them from returning.`;
    if (!await confirmUI(warning)) return;
    const result = await api('/api/recommendation',{company:CO,kind,ids,action});
    toast(result.message);
    if (!result.ok) return;
    if (action === 'accept') await rCo();
    await loadCompanySection('recommendations', true, kind);
}

rTarget = async function () {
    const generation = DETAIL.generation;
    const data = await api('/api/data?' + queryString({c: CO, d: SC, tab: TAB || 'overview', offset: 0, limit: PAGE_SIZE}));
    if (generation !== DETAIL.generation) return;
    bc(`<a href="#companies">Companies</a> / <a href="${esc(viewURL('co', {c: CO}))}">${esc(CO)}</a> / <b>${esc(data.scope || SC)}</b>`);
    const tabs = [['overview', 'Overview'], ['subdomains', 'Subdomains'], ['hosts', 'HTTP Services'], ['signals', 'Signals']];
    $('#main').innerHTML = `<div class="row page-heading"><h2>${esc(data.scope || SC)}</h2><span class="sp"></span><a class="btn" href="${esc(viewURL('co', {c: CO}))}">Back to company</a></div>${tabLinks('target', {c: CO, d: SC}, tabs, TAB)}<div id="tview"></div>`;
    const target = $('#tview');
    if (TAB === 'subdomains') {
        window._SUBS = data.subdomains || [];
        LAZY.page = data.page;
        target.innerHTML = `<div class="bar"><input class="in" id="sub-search" placeholder="Search HTTP-backed subdomains" aria-label="Search subdomains" oninput="filterSubdomains()"><span class="sp"></span><span class="mut" id="sub-count"></span></div><div class="tw"><table><thead><tr><th>Subdomain</th><th>HTTP</th><th>Services</th><th>First seen</th><th>Last seen</th></tr></thead><tbody id="sub-body"></tbody></table></div><div class="lazy-sentinel mut" id="load-more">Scroll to load more</div>`;
        renderSubdomains();
        watchMore(loadTargetSubdomains);
    } else if (TAB === 'hosts') {
        window._TH = data.hosts || [];
        LAZY.page = data.page;
        target.innerHTML = `<div class="row"><h3>HTTP Services</h3><span class="sp"></span><button class="btn sm" onclick="copyTargetHosts()">Copy loaded URLs</button></div>${serviceTable(window._TH)}<div class="lazy-sentinel mut" id="load-more">Scroll to load more</div>`;
        watchMore(loadTargetHosts);
    } else if (TAB === 'signals') {
        window._TE = data.events || [];
        LAZY.page = data.page;
        target.innerHTML = `<div id="target-events">${eventTable(window._TE, true)}</div><div class="lazy-sentinel mut" id="load-more">Scroll to load more</div>`;
        watchMore(loadTargetSignals);
    }
    else target.innerHTML = `<div class="grid">${[['HTTP subdomains', data.all], ['HTTP services', data.urls], ['DNS-only observations', data.dns_only_total], ['DNS-only last cycle', data.dns_only_last], ['IPs', data.ipcount], ['Runs retained', data.runs]].map(([label, count]) => `<div class="card metric"><span class="mut">${label}</span><strong>${num(count)}</strong></div>`).join('')}</div><div class="card"><h3>Explore this scope</h3><div class="row"><a class="btn" href="${esc(viewURL('target', {c: CO, d: SC, tab: 'subdomains'}))}">Browse subdomains</a><a class="btn" href="${esc(viewURL('target', {c: CO, d: SC, tab: 'hosts'}))}">Browse HTTP services</a></div></div>`;
};

function renderSubdomains() {
    const items = window._SUBS || [];
    $('#sub-count').textContent = `${num(LAZY.page?.total)} subdomains · ${num(items.length)} loaded`;
    $('#sub-body').innerHTML = items.map(item => `<tr><td>${hostLink(item.host)}</td><td>${liveBadge(item.http_live)}</td><td>${num(item.services)}</td><td class="mono mut">${fmt(item.first_seen)}</td><td class="mono mut">${fmt(item.last_seen)}</td></tr>`).join('') || emptyRow(5, 'No matching HTTP subdomains.');
    if ($('#load-more')) $('#load-more').textContent = LAZY.page?.has_more ? 'Scroll to load more' : 'All rows loaded';
}

let subdomainTimer = 0, subdomainRequest = 0;
function filterSubdomains() {
    clearTimeout(subdomainTimer);
    subdomainTimer = setTimeout(() => loadTargetSubdomains(true), 250);
}
async function loadTargetSubdomains(reset = false) {
    if (LAZY.loading) return;
    LAZY.loading = true;
    const request = ++subdomainRequest;
    try {
        const data = await api('/api/data?' + queryString({c: CO, d: SC, tab: 'subdomains', q: $('#sub-search')?.value || '', offset: reset ? 0 : (window._SUBS || []).length, limit: PAGE_SIZE}));
        if (request !== subdomainRequest) return;
        window._SUBS = reset ? data.subdomains || [] : [...(window._SUBS || []), ...(data.subdomains || [])];
        LAZY.page = data.page;
        renderSubdomains();
        watchMore(loadTargetSubdomains);
    } finally { LAZY.loading = false; }
}
async function loadTargetHosts() {
    if (LAZY.loading) return;
    LAZY.loading = true;
    try {
        const data = await api('/api/data?' + queryString({c: CO, d: SC, tab: 'hosts', offset: (window._TH || []).length, limit: PAGE_SIZE}));
        window._TH = [...(window._TH || []), ...(data.hosts || [])];
        LAZY.page = data.page;
        $('#tview .tw').outerHTML = serviceTable(window._TH);
        if ($('#load-more')) $('#load-more').textContent = LAZY.page?.has_more ? 'Scroll to load more' : 'All rows loaded';
        watchMore(loadTargetHosts);
    } finally { LAZY.loading = false; }
}
async function loadTargetSignals() {
    if (LAZY.loading) return;
    LAZY.loading = true;
    try {
        const data = await api('/api/data?' + queryString({c: CO, d: SC, tab: 'signals', offset: (window._TE || []).length, limit: PAGE_SIZE}));
        window._TE = [...(window._TE || []), ...(data.events || [])];
        LAZY.page = data.page;
        $('#target-events').innerHTML = eventTable(window._TE, true);
        if ($('#load-more')) $('#load-more').textContent = LAZY.page?.has_more ? 'Scroll to load more' : 'All rows loaded';
        watchMore(loadTargetSignals);
    } finally { LAZY.loading = false; }
}

async function rSubdomain() {
    const generation = DETAIL.generation;
    const host = DETAIL.route.h || '';
    const data = await api('/api/subdomain?' + queryString({c: CO, d: SC, h: host}));
    if (generation !== DETAIL.generation) return;
    detailBreadcrumb(data.host);
    const tabs = [['overview', 'Overview'], ['dns', 'DNS History'], ['http', 'HTTP History'], ['signals', 'Signals']];
    $('#main').innerHTML = `<div class="row page-heading"><h2 class="mono">${esc(data.host)}</h2><span class="sp"></span>${liveBadge(data.dns_live, 'DNS')}${liveBadge(data.http_live, 'HTTP')}<span class="pill o">${num((data.events || []).length)} Signals</span></div><div class="card detail-card">${tabLinks('subdomain', {c: CO, d: SC, h: data.host}, tabs, TAB)}<div id="detail-view"></div></div>${historyNote(data.history_note)}`;
    const target = $('#detail-view');
    if (TAB === 'dns') {
        target.innerHTML = `<div class="table-scroll"><table><thead><tr><th>Time (UTC)</th><th>Resolved</th><th>IPs</th></tr></thead><tbody>${newestFirst(data.dns_history).map(item => `<tr><td class="mono mut">${fmt(item.ts)}</td><td><span class="pill ${item.resolved ? 'g' : ''}">${item.resolved ? 'Yes' : 'No'}</span></td><td class="mono">${esc((item.ips || []).join(', ')) || '—'}</td></tr>`).join('') || emptyRow(3, 'No DNS snapshots recorded yet.')}</tbody></table></div>`;
    } else if (TAB === 'http') {
        target.innerHTML = (data.http_history || []).map(group => `<section class="history-group"><div class="row"><h3>${serviceLink(group.service)}</h3>${externalLink(group.service.url)}${statusBadge(group.service.status)}<span class="sp"></span>${liveBadge(group.service.live)}</div><div class="snapshot-grid"><div><span class="mut">Title</span><div>${esc(group.service.title) || '—'}</div></div><div><span class="mut">CDN</span><div>${esc(group.service.cdn) || '—'}</div></div><div><span class="mut">IP</span><div class="mono">${esc(group.service.ip) || '—'}</div></div></div>${snapshotTable(group.snapshots || [])}</section>`).join('') || '<p class="mut">No HTTP history recorded yet.</p>';
    } else if (TAB === 'signals') target.innerHTML = eventTable(data.events || [], false);
    else {
        const lifecycle = data.lifecycle || {};
        target.innerHTML = `<div class="overview-grid"><section><h3>Lifecycle</h3><dl class="lifecycle">${[['First Seen', fmt(lifecycle.first_seen)], ['Last Seen', fmt(lifecycle.last_seen)], ['First Resolved', fmt(lifecycle.first_resolved)]].map(([label, value]) => `<dt>${label}</dt><dd class="mono">${value}</dd>`).join('')}<dt>Ever Resolved</dt><dd>${lifecycle.ever_resolved === true ? '<span class="pill g">Yes</span>' : lifecycle.ever_resolved === false ? '<span class="pill">No</span>' : '<span class="mut">Unknown</span>'}</dd></dl></section><section><h3>Found By</h3>${(data.sources || []).map(source => `<div class="source-row"><span class="pill b">${esc(source.name)}</span><span class="mut">first ${fmt(source.first_seen)}</span></div>`).join('') || '<p class="mut">Source information was not recorded.</p>'}</section><section><h3>HTTP Services</h3>${(data.services || []).map(service => `<div class="service-summary"><div class="row">${externalLink(service.url)}${serviceLink(service)}<span class="pill mono">Port ${esc(service.port || (service.scheme === 'https' ? '443' : '80'))}</span>${liveBadge(service.live)}${statusBadge(service.status)}</div></div>`).join('') || '<p class="mut">No HTTP services observed.</p>'}</section></div>`;
    }
}

function snapshotTable(snapshots) {
    return `<div class="table-scroll"><table><thead><tr><th>Time (UTC)</th><th>Status</th><th>Title</th><th>IP</th></tr></thead><tbody>${newestFirst(snapshots).map(item => `<tr><td class="mono mut">${fmt(snapshotTime(item))}</td><td>${statusBadge(item.status)}</td><td>${esc(item.title) || '—'}</td><td class="mono">${esc(item.ip) || '—'}</td></tr>`).join('') || emptyRow(4, 'No retained HTTP snapshots.')}</tbody></table></div>`;
}

async function rService() {
    const generation = DETAIL.generation;
    const url = DETAIL.route.u || '';
    const data = await api('/api/service?' + queryString({c: CO, d: SC, u: url}));
    if (generation !== DETAIL.generation) return;
    const snapshot = data.current;
    detailBreadcrumb(data.host, snapshot?.scheme ? snapshot.scheme + ':' + (snapshot.port || (snapshot.scheme === 'https' ? '443' : '80')) : data.url);
    $('#main').innerHTML = `<div class="row page-heading"><h2 class="mono">${externalLink(data.url)} ${esc(data.url)}</h2><span class="sp"></span>${liveBadge(data.live)}</div><section class="card detail-card"><h3>Current Snapshot</h3>${snapshot ? `<div class="snapshot-grid">${[['Status', statusBadge(snapshot.status)], ['Port', '<span class="mono">' + esc(snapshot.port || (snapshot.scheme === 'https' ? '443' : '80')) + '</span>'], ['Title', esc(snapshot.title) || '—'], ['IP', '<span class="mono">' + (esc(snapshot.ip) || '—') + '</span>'], ['CDN', esc(snapshot.cdn) || '—'], ['Content Length', snapshot.content_length === undefined || snapshot.content_length === null ? '—' : num(snapshot.content_length)], ['Scanned At (UTC)', '<span class="mono">' + fmt(snapshotTime(snapshot)) + '</span>']].map(([label, value]) => `<div><span class="mut">${label}</span><div>${value}</div></div>`).join('')}</div><div class="snapshot-section"><div class="mut">Technologies</div>${(snapshot.tech || []).map(tech => `<span class="chip">${esc(tech)}</span>`).join('') || '<span class="mut">Not detected</span>'}</div><div class="snapshot-section"><div class="mut">Response Headers</div><div class="table-scroll"><table><tbody>${Object.entries(snapshot.headers || {}).map(([key, value]) => `<tr><td class="mono mut">${esc(key)}</td><td class="mono">${esc(value)}</td></tr>`).join('') || emptyRow(2, snapshot.headers === null || snapshot.headers === undefined ? 'Response headers were not captured for this snapshot.' : 'No response headers.')}</tbody></table></div></div><div class="snapshot-section"><div class="mut">Response Body${snapshot.body_truncated ? ' (truncated)' : ''}</div><pre class="box response-body">${snapshot.body === null || snapshot.body === undefined ? 'Response body was not captured for this snapshot.' : snapshot.body === '' ? '(Empty response body)' : esc(snapshot.body)}</pre></div>` : '<p class="mut">No HTTP snapshot available.</p>'}</section><section class="card detail-card"><h3>Snapshot History</h3>${snapshotTable(data.snapshots || [])}</section><section class="card detail-card"><h3>Signals</h3>${eventTable(data.events || [], false)}</section>${historyNote(data.history_note)}`;
}

function serviceTable(items) {
    return `<div class="tw"><table><thead><tr><th>Service</th><th>Status</th><th>Live</th><th>Title</th><th>Technologies</th><th>CDN</th><th>First seen</th><th>Last seen</th></tr></thead><tbody>${items.map(item => `<tr><td><div class="row">${externalLink(item.url)}${serviceLink(item)}</div><div class="mut small">${hostLink(item.host, item.company, item.domain)} · ${esc(item.company)} · ${esc(item.domain)}</div></td><td>${statusBadge(item.status)}</td><td>${liveBadge(item.live)}</td><td>${esc(item.title) || '—'}</td><td>${(item.tech || []).slice(0, 3).map(tech => `<span class="chip">${esc(tech)}</span>`).join('')}</td><td>${esc(item.cdn) || '—'}</td><td class="mono mut">${fmt(item.first_seen)}</td><td class="mono mut">${fmt(item.last_seen)}</td></tr>`).join('') || emptyRow(8, 'No matching HTTP services.')}</tbody></table></div>`;
}

rHosts = async function () {
    bc('<b>HTTP Services</b>');
    const generation = DETAIL.generation;
    const data = await api('/api/hosts?' + queryString({offset: 0, limit: PAGE_SIZE}));
    if (generation !== DETAIL.generation) return;
    HS = data.hosts || [];
    LAZY.page = data.page;
    const options = values => [...new Set(values.filter(Boolean))].sort().map(value => `<option value="${esc(value)}">${esc(value)}</option>`).join('');
    const facets = data.facets || {};
    $('#main').innerHTML = `<div class="row page-heading"><h2>HTTP Services</h2><span class="sp"></span><button class="btn" id="cp" onclick="copyAll()">Copy loaded</button><button class="btn" onclick="rHosts()">Refresh</button></div><div class="bar"><select id="fc" aria-label="Company" onchange="fH()"><option value="">All Companies</option>${options(facets.companies || [])}</select><select id="fa" aria-label="Scope" onchange="fH()"><option value="">All Scopes</option>${options(facets.scopes || [])}</select><select id="fl" aria-label="Live status" onchange="fH()"><option value="">All live states</option><option value="1">Live</option><option value="0">Offline</option><option value="unknown">Unknown</option></select><select id="fs" aria-label="HTTP status" onchange="fH()"><option value="">All Statuses</option><option value="2">2xx Success</option><option value="3">3xx Redirect</option><option value="4">4xx Client error</option><option value="5">5xx Server error</option><option value="0">No response</option></select><select id="fd" aria-label="CDN" onchange="fH()"><option value="">Any CDN</option>${options(facets.cdns || [])}</select><input class="in" id="fq" aria-label="Search services" placeholder="Search URL / title / tech" oninput="queueHostFilter()"><button class="btn pri" onclick="fH()">Filter</button></div><div class="row table-toolbar"><span class="mut">Sort by:</span>${[['first_seen', 'First Seen'], ['last_seen', 'Last Seen'], ['alive', 'Alive'], ['status', 'Status']].map(([key, title]) => `<button class="btn sm" data-s="${key}" onclick="HSORT=this.dataset.s;fH()">${title}</button>`).join('')}<span class="sp"></span><span class="mut small" id="host-count"></span></div><div id="host-table">${serviceTable(HS)}</div><div class="lazy-sentinel mut" id="load-more">Scroll to load more</div>`;
    renderHostCount();
    watchMore(() => loadHosts(false));
};

function renderHostCount() {
    window._HF = HS;
    $('#cp').textContent = `Copy all filtered (${num(LAZY.page?.total)})`;
    $('#host-count').textContent = `${num(LAZY.page?.total)} services · ${num(HS.length)} loaded`;
    document.querySelectorAll('[data-s]').forEach(button => button.classList.toggle('pri', button.dataset.s === HSORT));
    if ($('#load-more')) $('#load-more').textContent = LAZY.page?.has_more ? 'Scroll to load more' : 'All rows loaded';
}
let HOST_TIMER = null;
function queueHostFilter() { clearTimeout(HOST_TIMER); HOST_TIMER = setTimeout(() => fH(), 250); }
fH = function () { loadHosts(true); };
async function loadHosts(reset = false) {
    if (LAZY.loading) return;
    LAZY.loading = true;
    const value = id => $('#' + id)?.value || '';
    try {
        const data = await api('/api/hosts?' + queryString({offset: reset ? 0 : HS.length, limit: PAGE_SIZE, c: value('fc'), d: value('fa'), live: value('fl'), status: value('fs'), cdn: value('fd'), q: value('fq'), sort: HSORT}));
        HS = reset ? data.hosts || [] : [...HS, ...(data.hosts || [])];
        LAZY.page = data.page;
        $('#host-table').innerHTML = serviceTable(HS);
        renderHostCount();
        watchMore(() => loadHosts(false));
    } catch (error) { toast(error.message); }
    finally { LAZY.loading = false; }
}

function eventTarget(event) {
    const company = event.company || CO;
    const domain = event.domain || SC;
    let result = event.host ? hostLink(event.host, company, domain) : `<span class="mono">${esc(event.target)}</span>`;
    if (event.service_url) result += `<div class="small">${serviceLink({url: event.service_url, company, domain})}</div>`;
    return result;
}

function eventTable(events, includeTarget = true) {
    // Each view owns its row indexes so scanned text is never executable code.
    DETAIL.signalRows = events;
    return `<div class="table-scroll"><table><thead><tr><th>Time (UTC)</th><th>Severity</th><th>Type</th>${includeTarget ? '<th>Subdomain / Service</th>' : ''}<th>Details</th></tr></thead><tbody>${events.map((event, index) => `<tr><td class="mono mut">${fmt(event.ts)}</td><td>${severityBadge(event.sev)}</td><td>${esc(event.title || event.type)}${event.service_url ? `<div class="small mut">${esc(serviceLabel(event.service_url))}</div>` : ''}</td>${includeTarget ? '<td>' + eventTarget(event) + '</td>' : ''}<td><div class="signal-detail">${esc(event.detail || 'No details')}</div><button class="btn sm" onclick="showEvent(${index})">Details</button></td></tr>`).join('') || emptyRow(includeTarget ? 5 : 4, 'No signals.')}</tbody></table></div>`;
}

function serviceLabel(raw) {
    try { const url = new URL(raw); return url.protocol + (url.port || (url.protocol === 'https:' ? '443' : '80')); }
    catch (_) { return ''; }
}

function showEvent(index) {
    const event = DETAIL.signalRows[index];
    if (!event) return;
    $('#dt').innerHTML = severityBadge(event.sev) + ' ' + esc(event.title || event.type);
    $('#db').innerHTML = `<div class="mut small"><b>Target:</b> ${eventTarget(event)}<br><b>Company:</b> ${esc(event.company || CO)} · <b>Time:</b> ${fmt(event.ts)} UTC</div><pre class="box">${esc(event.detail || 'No details')}</pre>`;
    if (!$('#dlg').open) $('#dlg').showModal();
}

rSignals = async function () {
    const generation = DETAIL.generation;
    bc('<b>Signals</b>');
    const data = await api('/api/signals?' + queryString({offset: 0, limit: PAGE_SIZE}));
    if (generation !== DETAIL.generation) return;
    window._SG = data.events || [];
    LAZY.page = data.page;
    DETAIL.selected.clear();
    const options = values => [...new Set(values.filter(Boolean))].sort().map(value => `<option value="${esc(value)}">${esc(value)}</option>`).join('');
    const counts = Object.fromEntries(severityList.map(severity => [severity, 0]));
    window._SG.forEach(event => { if (!event.resolved && counts[event.sev] !== undefined) counts[event.sev]++; });
    $('#main').innerHTML = `<div class="row page-heading"><h2>Signals</h2><span class="sp"></span><button class="btn" onclick="rSignals()">Refresh</button></div><div class="bar severity-breakdown"><span class="mut small">Open signals (loaded):</span>${severityList.map(severity => `<span class="pill ${severityClass[severity]}" data-severity-count="${severity}">${severity[0] + severity.slice(1).toLowerCase()}: ${num(counts[severity])}</span>`).join('')}</div><div class="card signal-filters"><div class="row"><select id="gc" aria-label="Company" onchange="fS()"><option value="">All Companies</option>${options(window._SG.map(event => event.company))}</select><select id="gs" aria-label="Signal status" onchange="fS()"><option value="">All Statuses</option><option value="new">New</option><option value="resolved">Resolved</option></select><select id="gv" aria-label="Severity" onchange="fS()"><option value="">Severity</option>${severityList.map(severity => `<option>${severity}</option>`).join('')}</select><select id="gt" aria-label="Signal type" onchange="fS()"><option value="">Signal Type</option>${options(window._SG.map(event => event.type))}</select><select id="gtime" aria-label="Time range" onchange="fS()"><option value="">All time</option><option value="86400">Last 24 hours</option><option value="604800">Last 7 days</option><option value="2592000">Last 30 days</option></select><span class="sp"></span><button class="btn" onclick="toggleAdvancedSignals()" id="advanced-toggle" aria-expanded="false">☷ Advanced</button><button class="btn pri" onclick="fS()">Filter</button></div><div class="row advanced-signals" id="advanced-signals" hidden><input class="in" id="gq" aria-label="Search signals" placeholder="Search loaded signals" oninput="fS()"><select id="gd" aria-label="Scope" onchange="fS()"><option value="">All Scopes</option>${options(window._SG.map(event => event.domain))}</select><label class="small"><input type="checkbox" id="show-muted" onchange="fS()"> Show muted</label></div></div><div class="row table-toolbar"><span class="mut small" id="signal-count"></span><span class="sp"></span><button class="btn sm" id="resolve-selected" onclick="resolveSelectedSignals()" disabled>Resolve selected</button></div><div class="tw"><table><thead><tr><th><input type="checkbox" id="select-signals" aria-label="Select visible signals" onchange="selectVisibleSignals(this.checked)"></th><th>Time (UTC)</th><th>Severity</th><th>Type</th><th>Subdomain / Service</th><th>Details</th></tr></thead><tbody id="signal-body"></tbody></table></div><div class="lazy-sentinel mut" id="load-more">Scroll to load more</div>`;
    fS();
    watchMore(loadSignals);
};

async function loadSignals() {
    if (LAZY.loading) return;
    LAZY.loading = true;
    try {
        const data = await api('/api/signals?' + queryString({offset: (window._SG || []).length, limit: PAGE_SIZE}));
        window._SG = [...(window._SG || []), ...(data.events || [])];
        LAZY.page = data.page;
        fS();
        watchMore(loadSignals);
    } finally { LAZY.loading = false; }
}

function toggleAdvancedSignals() {
    const panel = $('#advanced-signals');
    panel.hidden = !panel.hidden;
    $('#advanced-toggle').setAttribute('aria-expanded', String(!panel.hidden));
}

fS = function () {
    if (!$('#signal-body')) return;
    document.querySelectorAll('[data-severity-count]').forEach(element => {
        const severity = element.dataset.severityCount;
        const count = (window._SG || []).filter(event => !event.resolved && event.sev === severity).length;
        element.textContent = severity[0] + severity.slice(1).toLowerCase() + ': ' + num(count);
    });
    const value = id => $('#' + id)?.value || '';
    const query = value('gq').toLowerCase();
    const since = value('gtime') ? Date.now() / 1000 - Number(value('gtime')) : 0;
    const items = (window._SG || []).filter(event => ($('#show-muted').checked || !event.muted) && (!value('gc') || event.company === value('gc')) && (!value('gd') || event.domain === value('gd')) && (!value('gv') || event.sev === value('gv')) && (!value('gt') || event.type === value('gt')) && (!value('gs') || (value('gs') === 'resolved') === !!event.resolved) && Number(event.ts || 0) >= since && (!query || (event.target + ' ' + event.detail + ' ' + event.title).toLowerCase().includes(query)));
    items.sort((a, b) => Number(b.ts || 0) - Number(a.ts || 0));
    window._SF = items.slice(0, 600);
    DETAIL.signalRows = window._SF;
    $('#signal-count').textContent = `${num(items.length)} matching · ${num((window._SG || []).length)} of ${num(LAZY.page?.total)} loaded`;
    if ($('#load-more')) $('#load-more').textContent = LAZY.page?.has_more ? 'Scroll to load more' : 'All rows loaded';
    $('#signal-body').innerHTML = window._SF.map((event, index) => `<tr class="${event.muted ? 'muted-row' : ''}"><td><input type="checkbox" aria-label="Select signal ${index + 1}" data-signal-index="${index}" onchange="selectSignal(${index},this.checked)" ${DETAIL.selected.has(event.id) ? 'checked' : ''}></td><td class="mono mut">${fmt(event.ts)}</td><td>${severityBadge(event.sev)}</td><td>${esc(event.title || event.type)}${event.muted ? ' <span class="pill">Muted</span>' : ''}</td><td>${eventTarget(event)}<div class="small mut">${esc(event.company)} · ${esc(event.domain)}</div></td><td><button class="btn sm" onclick="showEvent(${index})">Details</button><button class="btn sm" onclick="resolve(${index})">${event.resolved ? 'Reopen' : 'Resolve'}</button></td></tr>`).join('') || emptyRow(6, 'No matching signals.');
    updateSelection();
};

function selectSignal(index, selected) {
    const event = window._SF[index];
    if (!event || !event.id) return;
    if (selected) DETAIL.selected.add(event.id);
    else DETAIL.selected.delete(event.id);
    updateSelection();
}

function selectVisibleSignals(selected) {
    window._SF.forEach((event, index) => selectSignal(index, selected));
    document.querySelectorAll('[data-signal-index]').forEach(input => input.checked = selected);
    updateSelection();
}

function updateSelection() {
    const visible = window._SF || [];
    const selected = visible.filter(event => DETAIL.selected.has(event.id));
    const unresolved = selected.filter(event => !event.resolved);
    if ($('#select-signals')) {
        $('#select-signals').checked = visible.length > 0 && selected.length === visible.length;
        $('#select-signals').indeterminate = selected.length > 0 && selected.length < visible.length;
    }
    if ($('#resolve-selected')) {
        $('#resolve-selected').disabled = !unresolved.length;
        $('#resolve-selected').textContent = unresolved.length ? `Resolve selected (${num(unresolved.length)})` : 'Resolve selected';
    }
}

resolve = async function (index) {
    const event = window._SF[index];
    if (!event?.id) return;
    try {
        await api('/api/resolve', {id: event.id, resolved: !event.resolved});
        event.resolved = !event.resolved;
        fS();
    } catch (error) { toast(error.message); }
};

async function resolveSelectedSignals() {
    const selected = (window._SF || []).filter(event => DETAIL.selected.has(event.id) && !event.resolved);
    const button = $('#resolve-selected');
    button.disabled = true;
    try {
        for (const event of selected) {
            await api('/api/resolve', {id: event.id, resolved: true});
            event.resolved = true;
            DETAIL.selected.delete(event.id);
        }
        toast(`Resolved ${num(selected.length)} signals`);
    } catch (error) { toast(error.message); }
    fS();
}

sigDet = showEvent;
window.addEventListener('hashchange', () => {
    if ($('#dlg').open) $('#dlg').close();
    renderRoute();
});
renderRoute();

</script></body></html>'''


class BoundedThreadingHTTPServer(ThreadingHTTPServer):
    """Bound request concurrency so a burst cannot create unbounded worker threads."""
    daemon_threads = True
    request_queue_size = 64

    def __init__(self, server_address, handler, workers=None):
        configured = workers if workers is not None else as_int(os.environ.get("PANEL_WORKERS"), 12)
        self._worker_slots = threading.BoundedSemaphore(max(2, min(64, configured)))
        super().__init__(server_address, handler)

    def process_request(self, request, client_address):
        self._worker_slots.acquire()
        try:
            super().process_request(request, client_address)
        except Exception:
            self._worker_slots.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._worker_slots.release()


def main():
    ap = argparse.ArgumentParser(description="FELIX-764 recon dashboard")
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=8787)
    args = ap.parse_args()
    os.makedirs(BASE, exist_ok=True)
    os.makedirs(WORDLIST_DIR, exist_ok=True)
    print(f"FELIX-764 panel on http://{args.host}:{args.port}  (data: {BASE})")
    BoundedThreadingHTTPServer((args.host, args.port), H).serve_forever()


if __name__ == "__main__":
    main()
