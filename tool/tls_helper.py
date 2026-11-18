import base64
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from curl_cffi import requests


_sessions = {}


def _session(impersonate, proxy):
    key = (impersonate, proxy or "")
    s = _sessions.get(key)
    if s is None:
        s = requests.Session(impersonate=impersonate)
        s.verify = False
        _sessions[key] = s
    return s


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_POST(self):
        if self.path != "/request":
            self.send_error(404)
            return

        try:
            size = int(self.headers.get("content-length", "0"))
            req = json.loads(self.rfile.read(size))
            headers = {k: v for k, v in req.get("headers", {}).items() if k.lower() not in {
                "connection", "proxy-connection", "keep-alive", "transfer-encoding", "content-length", "host",
            }}
            body = base64.b64decode(req.get("body", "") or "")
            proxy = req.get("proxy")
            proxies = {"http": proxy, "https": proxy} if proxy else None
            resp = _session(req.get("impersonate") or "chrome110", proxy).request(
                req["method"],
                req["url"],
                headers=headers,
                data=body or None,
                proxies=proxies,
                timeout=req.get("timeout", 30),
                allow_redirects=False,
            )
            out_headers = {}
            for k, v in resp.headers.items():
                if k.lower() not in {"content-length", "content-encoding", "transfer-encoding", "connection"}:
                    out_headers[k] = v
            data = json.dumps({
                "status": resp.status_code,
                "reason": resp.reason,
                "headers": out_headers,
                "body": base64.b64encode(resp.content).decode(),
            }).encode()
            self.send_response(200)
            self.send_header("content-type", "application/json")
            self.send_header("content-length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
        except Exception as e:
            data = str(e).encode()
            self.send_response(502)
            self.send_header("content-type", "text/plain")
            self.send_header("content-length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

    def log_message(self, fmt, *args):
        return


if __name__ == "__main__":
    ThreadingHTTPServer(("127.0.0.1", 18787), Handler).serve_forever()
