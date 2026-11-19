import base64
import json
import ssl
import sys
import threading
import time
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from curl_cffi import CurlOpt, requests


_sessions = {}
_session_lock = threading.Lock()
_state_lock = threading.Lock()
_dns_cache = {}
_bad_pins = {}
_edge_cache = {"ips": ["104.18.94.41", "104.18.95.41"], "until": 0.0}

_SKIP_REQUEST = {
    "connection",
    "proxy-connection",
    "keep-alive",
    "transfer-encoding",
    "content-length",
    "host",
    "upgrade",
    "accept-encoding",
}
_CLIENT_HINTS = {
    # 只有浏览器主版本和伪装目标不一致时才丢掉。版本对齐后必须原样转发，
    # 否则 JS 里的品牌和上游默认头会互相矛盾。
    "user-agent",
    "sec-ch-ua",
    "sec-ch-ua-mobile",
    "sec-ch-ua-platform",
    "sec-ch-ua-full-version-list",
    "sec-ch-ua-arch",
    "sec-ch-ua-bitness",
    "sec-ch-ua-platform-version",
    "sec-ch-ua-model",
    "sec-ch-ua-wow64",
    "sec-ch-ua-form-factors",
}
_SKIP_RESPONSE = {
    "content-length",
    "content-encoding",
    "transfer-encoding",
    "connection",
    "proxy-connection",
    "keep-alive",
    "upgrade",
}
_FALLBACK_EDGES = ("104.18.94.41", "104.18.95.41")
# Turnstile 不会等 30 秒。死连接在 8 秒内丢掉，最多再换一条新连接。
_ATTEMPT_TIMEOUT = 8
_MAX_ATTEMPTS = 2
_BAD_PIN_TTL = 60


def _log(message):
    sys.stderr.write(message.rstrip() + "\n")
    sys.stderr.flush()


def is_challenge_host(host):
    host = (host or "").lower().rstrip(".")
    return host == "challenges.cloudflare.com" or host.endswith(".challenges.cloudflare.com")


def _public_v4(records):
    return [
        ip
        for ip in records or []
        if isinstance(ip, str) and ":" not in ip and not ip.startswith("198.18.") and not ip.startswith("198.19.")
    ]


def _public_v6(records):
    return [ip for ip in records or [] if isinstance(ip, str) and ":" in ip and not ip.startswith("198.")]


def _resolve_address(ip):
    return f"[{ip}]" if ":" in ip else ip


def pin_candidates(host, a_records, aaaa_records, edges):
    """IPv6-only challenge names must not use the system resolver.

    Fake-ip has no route for these names. Pin them to the DoH AAAA addresses,
    which complete the handshake; the challenges.cloudflare.com IPv4s reset
    this SNI. Host and SNI stay on the original URL. Hosts with real A records
    are not pinned. IPv4 edges are only a fallback after the AAAA addresses.
    """
    if not is_challenge_host(host) or _public_v4(a_records):
        return []
    usable = []
    for ip in _public_v6(aaaa_records) + _public_v4(edges):
        if ip not in usable:
            usable.append(ip)
    return usable


def _doh(name, typ):
    context = ssl._create_unverified_context()
    opener = urllib.request.build_opener(
        urllib.request.ProxyHandler({}),
        urllib.request.HTTPSHandler(context=context),
    )
    quoted = urllib.parse.quote(name)
    errors = []
    for url in (
        f"https://1.1.1.1/dns-query?name={quoted}&type={typ}",
        f"https://8.8.8.8/resolve?name={quoted}&type={typ}",
    ):
        try:
            request = urllib.request.Request(url, headers={"Accept": "application/dns-json"})
            with opener.open(request, timeout=5) as response:
                body = json.loads(response.read().decode())
            answers = []
            for item in body.get("Answer") or []:
                data = item.get("data")
                if item.get("type") in (1, 28) and isinstance(data, str):
                    answers.append(data)
            return answers
        except Exception as exc:
            errors.append(exc)
    raise errors[-1]


def _edge_ips():
    now = time.time()
    with _state_lock:
        if _edge_cache["until"] > now and _edge_cache["ips"]:
            return list(_edge_cache["ips"])
    found = []
    try:
        for candidate in _doh("challenges.cloudflare.com", "A"):
            if candidate not in found and candidate in _public_v4([candidate]):
                found.append(candidate)
    except Exception as exc:
        _log(f"tls-helper edge lookup failed: {exc}")
    for ip in _FALLBACK_EDGES:
        if ip not in found:
            found.append(ip)
    with _state_lock:
        _edge_cache["ips"] = found
        _edge_cache["until"] = time.time() + 300
    return list(found)


def _lookup_pins(host):
    if not is_challenge_host(host):
        return []
    now = time.time()
    with _state_lock:
        cached = _dns_cache.get(host)
        if cached and cached[0] > now:
            return list(cached[1])
    try:
        candidates = pin_candidates(host, _doh(host, "A"), _doh(host, "AAAA"), _edge_ips())
    except Exception as exc:
        _log(f"tls-helper dns {host} failed: {exc}")
        candidates = list(_edge_ips())
    with _state_lock:
        _dns_cache[host] = (time.time() + 300, list(candidates))
    return candidates


def _usable_pins(host):
    candidates = _lookup_pins(host)
    if not candidates:
        return []
    now = time.time()
    with _state_lock:
        bad = _bad_pins.get(host, {})
        usable = [ip for ip in candidates if bad.get(ip, 0) <= now]
    if usable:
        return usable
    return list(candidates)


def _mark_pin_bad(host, pin):
    if not pin:
        return
    with _state_lock:
        _bad_pins.setdefault(host, {})[pin] = time.time() + _BAD_PIN_TTL
    _log(f"tls-helper pin bad {host} {pin}")


class _Dropped(Exception):
    def __init__(self):
        super().__init__("tls-helper session dropped")
        self.code = 28


class _Slot:
    def __init__(self, session):
        self.session = session
        self.lock = threading.Lock()
        self.dead = False


def _session_key(impersonate, proxy, resolve):
    return (impersonate, proxy or "", resolve or "")


def _session(impersonate, proxy, resolve):
    key = _session_key(impersonate, proxy, resolve)
    with _session_lock:
        slot = _sessions.get(key)
        if slot is None or slot.dead:
            options = {}
            if resolve:
                options[CurlOpt.RESOLVE] = [resolve]
            if not proxy:
                options[CurlOpt.NOPROXY] = "*"
            session = requests.Session(
                impersonate=impersonate,
                curl_options=options or None,
                trust_env=False,
            )
            session.verify = False
            slot = _Slot(session)
            _sessions[key] = slot
        return slot


def _kill_slot(slot, impersonate, proxy, resolve):
    key = _session_key(impersonate, proxy, resolve)
    with _session_lock:
        slot.dead = True
        if _sessions.get(key) is slot:
            _sessions.pop(key, None)


def _close_quietly(session):
    if session is None:
        return
    try:
        session.close()
    except Exception:
        pass


def _curl_code(exc):
    code = getattr(exc, "code", None)
    try:
        code = int(code)
    except (TypeError, ValueError):
        code = None
    if code in (28, 35):
        return code
    text = str(exc)
    if "curl: (28)" in text:
        return 28
    if "curl: (35)" in text:
        return 35
    return None


def _attempt(impersonate, proxy, proxies, resolve, method, url, headers, body, timeout):
    slot = _session(impersonate, proxy, resolve)
    killed = None
    try:
        with slot.lock:
            if slot.dead:
                raise _Dropped()
            try:
                return slot.session.request(
                    method,
                    url,
                    headers=headers,
                    data=body or None,
                    proxies=proxies,
                    timeout=timeout,
                    allow_redirects=False,
                )
            except Exception as exc:
                if _curl_code(exc) is None:
                    raise
                killed = slot.session
                _kill_slot(slot, impersonate, proxy, resolve)
                raise
    finally:
        _close_quietly(killed)


def _upstream(method, url, headers, body, impersonate, proxy, proxies, host, port):
    last_error = None
    for attempt in range(1, _MAX_ATTEMPTS + 1):
        pins = _usable_pins(host)
        pin = pins[0] if pins else None
        resolve = f"{host}:{port}:{_resolve_address(pin)}" if pin else None
        if pin:
            _log(f"tls-helper pin {host} -> {pin}")
        try:
            return _attempt(
                impersonate,
                proxy,
                proxies,
                resolve,
                method,
                url,
                headers,
                body,
                _ATTEMPT_TIMEOUT,
            )
        except Exception as exc:
            code = _curl_code(exc)
            if code is None:
                raise
            last_error = exc
            _log(
                f"tls-helper retry curl {code} {method} {url[:140]} "
                f"pin={pin or '-'} attempt={attempt}"
            )
            if code == 35 and pin:
                _mark_pin_bad(host, pin)
            if attempt == _MAX_ATTEMPTS:
                break
    raise last_error


def _best_chrome():
    try:
        from curl_cffi.requests.impersonate import BrowserType

        names = []
        for item in BrowserType:
            name = item.value
            if name.startswith("chrome") and "android" not in name and "macos" not in name:
                digits = "".join(ch for ch in name if ch.isdigit())
                if digits:
                    names.append((int(digits), name))
        if names:
            return max(names)[1]
    except Exception:
        pass
    return "chrome136"


def _impersonate_major(impersonate):
    digits = "".join(ch for ch in (impersonate or "") if ch.isdigit())
    return int(digits) if digits else None


def _header_value(raw, name):
    for key, value in (raw or {}).items():
        if str(key).lower() == name:
            if isinstance(value, list):
                return ", ".join(str(item) for item in value)
            return str(value)
    return ""


def _client_hints_match(raw, impersonate):
    target = _impersonate_major(impersonate)
    if target is None:
        return False
    ua = _header_value(raw, "user-agent")
    marker = f"Chrome/{target}."
    return marker in ua or ua.endswith(f"Chrome/{target}")


def _request_headers(raw, impersonate):
    skip = set(_SKIP_REQUEST)
    if not _client_hints_match(raw, impersonate):
        skip.update(_CLIENT_HINTS)
    headers = {}
    for key, value in (raw or {}).items():
        name = str(key)
        lower = name.lower()
        if lower in skip or name.startswith(":"):
            continue
        if isinstance(value, list):
            separator = "; " if lower == "cookie" else ", "
            text = separator.join(str(item) for item in value)
        else:
            text = str(value)
        headers[name] = text.replace("\r", " ").replace("\n", " ")
    return headers


def _response_headers(response):
    grouped = {}
    for key, value in response.headers.multi_items():
        if value is None or key.lower() in _SKIP_RESPONSE:
            continue
        grouped.setdefault(key, []).append(str(value).replace("\r", " ").replace("\n", " "))
    return {key: (values if len(values) > 1 else values[0]) for key, values in grouped.items()}


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_GET(self):
        if self.path != "/health":
            self.send_error(404)
            return
        data = b'{"ok":true}'
        self.send_response(200)
        self.send_header("content-type", "application/json")
        self.send_header("content-length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_POST(self):
        if self.path != "/request":
            self.send_error(404)
            return

        try:
            size = int(self.headers.get("content-length", "0"))
            req = json.loads(self.rfile.read(size))
            parsed = urllib.parse.urlparse(req["url"])
            host = parsed.hostname or ""
            port = parsed.port or (443 if parsed.scheme == "https" else 80)
            body = base64.b64decode(req.get("body", "") or "")
            proxy = req.get("proxy")
            proxies = {"http": proxy, "https": proxy} if proxy else None
            impersonate = req.get("impersonate") or "chrome136"
            if is_challenge_host(host):
                impersonate = _best_chrome()
            headers = _request_headers(req.get("headers"), impersonate)
            resp = _upstream(
                req["method"],
                req["url"],
                headers,
                body,
                impersonate,
                proxy,
                proxies,
                host,
                port,
            )
            preview = resp.content[:60]
            cookie_names = [
                str(value).split("=", 1)[0]
                for key, value in resp.headers.multi_items()
                if str(key).lower() == "set-cookie"
            ]
            meta = []
            for key, value in resp.headers.items():
                if str(key).lower() in ("cf-ray", "server", "refresh", "location", "cf-mitigated"):
                    meta.append(f"{key}={str(value)[:80]}")
            _log(
                f"tls-helper {impersonate} {resp.status_code} {req.get('method')} {req.get('url', '')[:160]} "
                f"ua={headers.get('user-agent', headers.get('User-Agent', '-'))[:80]!r} "
                f"ch={headers.get('sec-ch-ua', headers.get('Sec-Ch-Ua', '-'))[:80]!r} "
                f"cookies={cookie_names} meta={meta} body={preview!r}"
            )

            data = json.dumps({
                "status": resp.status_code,
                "reason": resp.reason,
                "headers": _response_headers(resp),
                "body": base64.b64encode(resp.content).decode(),
            }).encode()
            self.send_response(200)
            self.send_header("content-type", "application/json")
            self.send_header("content-length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
        except Exception as exc:
            data = str(exc).encode("utf-8", "replace")
            self.send_response(502)
            self.send_header("content-type", "text/plain")
            self.send_header("content-length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

    def log_message(self, fmt, *args):
        return


if __name__ == "__main__":
    ThreadingHTTPServer(("127.0.0.1", 18787), Handler).serve_forever()
