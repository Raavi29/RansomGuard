"""HTTP front door of the host store (runs on the host, private link only).

Endpoints (JSON in, JSON out):

* ``POST /v1/chain``        {"run", "entries": [...]}
* ``POST /v1/package``      {"run", "pkg", "files": {relpath: base64}}
* ``POST /v1/supplement``   {"run", "pkg", "files": {relpath: base64}}
* ``POST /v1/groundtruth``  {"run", "records": [...]}   (emulator's own line)
* ``GET  /v1/health``

Bind it to the host-only network address, never to a public interface.
"""

from __future__ import annotations

import argparse
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from ransomguard.host.store import HostStore

MAX_BODY = 512 * 1024 * 1024


def make_handler(store: HostStore):
    class Handler(BaseHTTPRequestHandler):
        server_version = "RansomGuardSink/1"

        def log_message(self, fmt, *args):  # keep test output quiet
            pass

        def _send(self, code: int, obj: dict) -> None:
            data = json.dumps(obj).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self):
            if self.path == "/v1/health":
                self._send(200, {"ok": True, "host_key_fpr": store.keys.fingerprint})
            else:
                self._send(404, {"ok": False})

        def do_POST(self):
            try:
                n = int(self.headers.get("Content-Length", "0"))
                if n <= 0 or n > MAX_BODY:
                    return self._send(413, {"ok": False, "problem": "bad size"})
                body = json.loads(self.rfile.read(n))
                run = body["run"]
                if self.path == "/v1/chain":
                    return self._send(200, store.receive_chain(run, body["entries"]))
                if self.path == "/v1/package":
                    return self._send(200, store.receive_package(run, body["pkg"], body["files"]))
                if self.path == "/v1/supplement":
                    return self._send(200, store.receive_supplement(run, body["pkg"], body["files"]))
                if self.path == "/v1/groundtruth":
                    return self._send(200, store.receive_groundtruth(run, body["records"]))
                return self._send(404, {"ok": False})
            except Exception as exc:  # noqa: BLE001 - never crash the sink on bad input
                return self._send(400, {"ok": False, "problem": f"{type(exc).__name__}: {str(exc)[:200]}"})

    return Handler


class SinkServer:
    """Runs the sink in a background thread (used by tests and the local harness)."""

    def __init__(self, store: HostStore, host: str = "127.0.0.1", port: int = 0):
        self.store = store
        self.httpd = ThreadingHTTPServer((host, port), make_handler(store))
        self.thread = threading.Thread(target=self.httpd.serve_forever, name="rg-sink", daemon=True)

    @property
    def url(self) -> str:
        h, p = self.httpd.server_address[:2]
        return f"http://{h}:{p}"

    def start(self) -> "SinkServer":
        self.thread.start()
        return self

    def stop(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()


def main(argv=None) -> None:
    ap = argparse.ArgumentParser(description="RansomGuard host evidence sink")
    ap.add_argument("--store", required=True, help="host-only folder for evidence and keys")
    ap.add_argument("--bind", default="127.0.0.1", help="host-only address (never a public one)")
    ap.add_argument("--port", type=int, default=8740)
    ap.add_argument("--silence-limit", type=float, default=3.0)
    args = ap.parse_args(argv)
    store = HostStore(args.store)
    store.start_watchdog(args.silence_limit)
    srv = SinkServer(store, args.bind, args.port)
    print(f"sink listening on {srv.url}, host key {store.keys.fingerprint}")
    srv.httpd.serve_forever()


if __name__ == "__main__":
    main()
