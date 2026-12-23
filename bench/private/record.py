#!/usr/bin/env python3
"""Stores the exact request an agent would send, and answers with an error.
Keys and other headers are not stored."""

import argparse
import http.server
import json

ERROR = b'{"type":"error","error":{"type":"invalid_request_error","message":"recorder only"}}'


def server(port, out):
    class Recorder(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            body = self.rfile.read(int(self.headers.get("content-length", 0)))
            with open(out, "a", encoding="utf-8") as log:
                log.write(json.dumps({"path": self.path, "body": body.decode("utf-8", "replace")}) + "\n")
            self.reply(400, ERROR)

        def do_GET(self):
            self.reply(404, b"")

        def reply(self, status, body):
            self.send_response(status)
            self.send_header("content-type", "application/json")
            self.send_header("content-length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    return http.server.ThreadingHTTPServer(("127.0.0.1", port), Recorder)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, default=18777)
    parser.add_argument("--out", default="requests.jsonl")
    args = parser.parse_args()
    server(args.port, args.out).serve_forever()
