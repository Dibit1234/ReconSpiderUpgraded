"""A crawl reads. It opens nothing that changes something, and waits when it is told to."""

import json
import os
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PAGES = {
    "/": """<a href="/orders/57">order</a><a href="/orders/57/cancel">x</a><a href="/invoices/9/pay?now=1">x</a><a href="/approve/12">x</a>
            <a href="/shop?add-to-cart=3">x</a><a href="/logout">x</a><a href="/checkout">checkout</a><a href="/slow">slow</a>
            <form action="/newsletter" method="POST"><input name="email"></form><form action="/find"><input name="q"></form>
            <script src="/app.js"></script>""",
    "/app.js": """const b={baseURL:"/backend"};export const f=(e,t)=>o.post(`/orders/${e}/notes`,{text:t,visible:!0});o.get("/orders/export?format=csv")""",
}


def test_crawl(tmp_path):
    seen, limited = [], {"/slow": 1}

    class Site(BaseHTTPRequestHandler):
        def do_GET(self):
            seen.append((time.time(), self.path))
            path = self.path.partition("?")[0]
            wait = limited.pop(path, None)
            self.send_response(429 if wait else 200)
            if wait:
                self.send_header("Retry-After", str(wait))
            self.send_header("Content-Type", "application/javascript" if path.endswith(".js") else "text/html")
            self.end_headers()
            self.wfile.write(PAGES.get(path, "<p>page " + path + "</p>").encode())

        def log_message(self, *a):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Site)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    subprocess.run([sys.executable, os.path.join(ROOT, "ReconSpiderUpgraded.py"), f"http://127.0.0.1:{server.server_port}/", "-o", str(tmp_path), "-q", "--no-seed"],
                   stdout=subprocess.DEVNULL, timeout=60, check=True)
    server.shutdown()
    paths = [p for _, p in seen]
    assert {"/orders/57", "/checkout", "/find", "/app.js"} <= set(paths)
    assert not [p for p in paths if any(x in p for x in ("cancel", "pay", "approve", "add-to-cart", "logout", "newsletter"))]
    slow = [t for t, p in seen if p == "/slow"]
    assert len(slow) == 2 and slow[1] - slow[0] >= 1
    (result,) = [json.load(open(os.path.join(d, "results.json"), encoding="utf-8")) for d, _, files in os.walk(tmp_path) if "results.json" in files]
    assert [(r["method"], r["path"], r["fields"]) for r in result["requests"]] == [("GET", "/orders/export", ["format"]), ("POST", "/orders/{}/notes", ["text", "visible"])]
    assert result["api_bases"] == ["/backend"]
    assert {(f["method"], tuple(f["fields"])) for f in result["forms"]} == {("POST", ("email",)), ("GET", ("q",))}


def test_scripts_on_a_cdn(tmp_path):
    """The site's own CDN is read like by a browser: scripts only, without the session."""
    seen = []

    class Cdn(BaseHTTPRequestHandler):
        def do_GET(self):
            seen.append((self.path, dict(self.headers)))
            self.send_response(200)
            self.send_header("Content-Type", "application/javascript")
            self.end_headers()
            self.wfile.write(b'o.post("/api/loans",{amount:e});const c="/api/config",d="/guide.pdf";e("./node_modules/axios/lib/axios.js");e("./src/shared.js");import("./view-3f9c2ab1.js")')

        def log_message(self, *a):
            pass

    cdn = ThreadingHTTPServer(("127.0.0.2", 0), Cdn)

    class Site(Cdn):
        def do_GET(self):
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.end_headers()
            self.wfile.write(f'<script src="http://127.0.0.2:{cdn.server_port}/app.js"></script>'.encode())

    site = ThreadingHTTPServer(("127.0.0.1", 0), Site)
    for s in (cdn, site):
        threading.Thread(target=s.serve_forever, daemon=True).start()
    start = f"http://127.0.0.1:{site.server_port}/"
    subprocess.run([sys.executable, os.path.join(ROOT, "ReconSpiderUpgraded.py"), start, "-o", str(tmp_path), "-q", "--no-seed", "--probe", "--files", "--cookie", "session=secret", "-H", "Authorization: Bearer secret"],
                   stdout=subprocess.DEVNULL, timeout=90, check=True)
    cdn.shutdown(), site.shutdown()
    assert {p for p, _ in seen} == {"/app.js", "/view-3f9c2ab1.js"}
    for _, headers in seen:
        assert headers["Referer"] == start and "secret" not in str(headers)
    (result,) = [json.load(open(os.path.join(d, "results.json"), encoding="utf-8")) for d, _, files in os.walk(tmp_path) if "results.json" in files]
    assert ("POST", "/api/loans") in [(r["method"], r["path"]) for r in result["requests"]]
