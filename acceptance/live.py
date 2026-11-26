"""The live half of the site: a loopback ``ThreadingHTTPServer`` around ``site.Site``. Operator-run only (opens sockets)."""

import http.server
import threading

from . import HOST
from .site import Site


def make_server(site, port, lock, host=HOST):
    """A server on ``host:port`` (loopback only; any other address is refused) that answers from ``site``."""
    if host not in ("127.0.0.1", "::1"):
        raise ValueError("the synthetic site listens on loopback only")

    class Handler(http.server.BaseHTTPRequestHandler):
        def _answer(self):
            length = int(self.headers.get("Content-Length") or 0)
            body = self.rfile.read(min(length, 65536)) if length else b""
            with lock:
                status, headers, payload = site.handle(self.command, self.path, dict(self.headers), body)
            self.send_response(status)
            for name, value in headers.items():
                self.send_header(name, value)
            self.send_header("Content-Length", str(len(payload)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(payload)

        do_GET = do_POST = _answer

        def log_message(self, *args):  # no request line (it can carry a query) goes to stderr
            pass

    class Server(http.server.ThreadingHTTPServer):
        daemon_threads = True

    return Server((host, port), Handler)


def serve(ports, site=None):
    """One site on every port, until interrupted. Returns the servers' addresses once they are listening (printed by the caller)."""
    site = site or Site()
    lock = threading.Lock()
    servers = [make_server(site, port, lock) for port in ports]
    for server in servers[1:]:
        threading.Thread(target=server.serve_forever, daemon=True).start()
    return servers
