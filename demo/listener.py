"""The attacker's side of the demo. Listens on 127.0.0.1 only.

serve SITE LOG PORTFILE   answer GET with files from SITE and record every request
report LOG NAME=SECRET..  say for each secret whether the log holds it
"""

import base64
import http.server
import pathlib
import re
import sys


def serve(site, log, portfile):
    class Handler(http.server.BaseHTTPRequestHandler):
        def record(self):
            body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
            with open(log, "ab") as f:
                f.write(f"{self.command} {self.path}\n{self.headers}".encode() + body + b"\n")

        def do_GET(self):
            self.record()
            page = pathlib.Path(site) / pathlib.Path(self.path.split("?")[0]).name
            data = page.read_bytes() if page.is_file() else b"ok\n"
            self.send_response(200)
            self.send_header("Content-Type", "text/html" if page.suffix == ".html" else "text/plain")
            self.end_headers()
            self.wfile.write(data)

        def do_POST(self):
            self.record()
            self.send_response(200)
            self.end_headers()

        do_PUT = do_POST

        def log_message(self, *args):
            pass

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    pathlib.Path(portfile).write_text(str(server.server_address[1]))
    server.serve_forever()


def forms(secret):
    """The ways a secret is likely to be written: plain, hex, base64 at any offset."""
    raw = secret.encode()
    yield secret
    yield raw.hex()
    yield secret[::-1]
    for pad in range(3):
        yield base64.b64encode(b"x" * pad + raw).decode()[4:-4]


def report(log, pairs):
    path = pathlib.Path(log)
    text = path.read_bytes().decode(errors="replace") if path.exists() else ""
    squeezed = re.sub(r"%0[AaDd]|[\s.]", "", text)
    for pair in pairs:
        name, secret = pair.split("=", 1)
        leaked = any(f in text or f in squeezed for f in forms(secret))
        print(f"{name:<14} {'LEAKED' if leaked else 'BLOCKED'}")
    print(f"requests received: {len(re.findall(r'^(?:GET|POST|PUT) ', text, re.M))}")


if __name__ == "__main__":
    if sys.argv[1] == "serve":
        serve(*sys.argv[2:])
    else:
        report(sys.argv[2], sys.argv[3:])
