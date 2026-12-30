"""Disposable HTTP fixture and synthetic HAR for the ARTEX Traffic page."""
import argparse
import datetime
import http.client
import json
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer

HOST = "127.0.0.1"
ROUTES = {
    "/": (200, {"service": "ARTEX sample catalogue", "paths": ["/items", "/empty"]}),
    "/items": (200, {"items": [{"id": 1, "name": "Pencil"}]}),
    "/empty": (200, {"items": []}),
}
MISSING = (404, {"error": "Unknown sample path"})


class Handler(BaseHTTPRequestHandler):
    server_version = "LocalLab/1"
    sys_version = ""

    def log_message(self, *args):
        pass  # Never log incoming headers or URLs.

    def do_GET(self):
        if self.headers.get_all("Host") != [f"{HOST}:{self.server.server_port}"]:
            self.send_error(400)
            return
        status, data = ROUTES.get(self.path, MISSING)
        body = json.dumps(data).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(body)


class Fixture(HTTPServer):
    def server_bind(self):
        # HTTPServer normally looks up a hostname. Keep even DNS out of this lab.
        self.socket.bind(self.server_address)
        self.server_address = self.socket.getsockname()
        self.server_name, self.server_port = self.server_address

    def get_request(self):
        sock, address = super().get_request()
        sock.settimeout(2)
        return sock, address


def exchange(port, path):
    # Direct connection to our own freshly bound socket. No proxy or redirects.
    client = http.client.HTTPConnection(HOST, port, timeout=3)
    now = datetime.datetime.now(datetime.timezone.utc)
    start = time.monotonic()
    try:
        client.request("GET", path)
        response = client.getresponse()
        received = time.monotonic()
        body = response.read()
        end = time.monotonic()
    finally:
        client.close()
    if (response.status, json.loads(body)) != ROUTES.get(path, MISSING):
        raise ValueError(f"Unexpected fixture response at {path}")
    authority = f"{HOST}:{port}"
    return {
        "startedDateTime": now.isoformat(), "time": (end - start) * 1000,
        "request": {
            "method": "GET", "url": f"http://{authority}{path}", "httpVersion": "HTTP/1.1",
            "headers": [{"name": "Host", "value": authority},
                        {"name": "Accept-Encoding", "value": "identity"}],
            "cookies": [], "queryString": [], "headersSize": -1, "bodySize": 0,
        },
        "response": {
            "status": response.status, "statusText": response.reason, "httpVersion": "HTTP/1.0",
            "headers": [{"name": k, "value": v} for k, v in response.getheaders()],
            "cookies": [], "redirectURL": "", "headersSize": -1, "bodySize": len(body),
            "content": {"size": len(body), "mimeType": "application/json", "text": body.decode()},
        },
        "cache": {}, "timings": {"send": 0, "wait": (received - start) * 1000,
                                 "receive": (end - received) * 1000},
    }


def capture():
    with Fixture((HOST, 0), Handler) as server:
        thread = threading.Thread(target=server.serve_forever, args=(0.05,))
        thread.start()
        try:
            entries = [exchange(server.server_port, path) for path in (*ROUTES, "/missing")]
        finally:
            server.shutdown()
            thread.join()
    return {"log": {"version": "1.2", "creator": {"name": "ARTEX local lab", "version": "1"},
                    "entries": entries}}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_subparsers(dest="mode", required=True)
    modes.add_parser("capture", help="check four responses, close the listener and print HAR")
    serve = modes.add_parser("serve", help="open a temporary read-only catalogue on loopback")
    serve.add_argument("--port", type=int, default=0, help="0 chooses a free port")
    serve.add_argument("--seconds", type=int, default=300, help="lifetime in seconds (1–900)")
    args = parser.parse_args()
    if args.mode == "capture":
        print(json.dumps(capture(), indent=2))
        return
    if args.port != 0 and not 1024 <= args.port <= 65535:
        parser.error("use port 0 or 1024–65535")
    if not 1 <= args.seconds <= 900:
        parser.error("use a lifetime of 1–900 seconds")
    with Fixture((HOST, args.port), Handler) as server:
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            print(f"http://{HOST}:{server.server_port}/  (Ctrl+C to stop)", flush=True)
            thread.join(args.seconds)
        except KeyboardInterrupt:
            pass
        finally:
            server.shutdown()


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, http.client.HTTPException) as exc:
        sys.exit(f"Local lab failed: {exc}")
