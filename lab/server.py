import argparse
import ssl
from http.server import BaseHTTPRequestHandler
from http.server import ThreadingHTTPServer
from pathlib import Path

parser = argparse.ArgumentParser()
parser.add_argument("--hardened", action="store_true")
args = parser.parse_args()


class LabHandler(BaseHTTPRequestHandler):

    def do_GET(self):
        body = b"<html><body>ReconX HTTPS Lab</body></html>"

        self.send_response(200)
        self.send_header("Content-Type", "text/html")

        if args.hardened:
            self.send_header(
                "X-Content-Type-Options",
                "nosniff"
            )

            self.send_header(
                "X-Frame-Options",
                "DENY"
            )

            self.send_header(
                "Content-Security-Policy",
                "default-src 'none'; frame-ancestors 'none'"
            )

            self.send_header(
                "Referrer-Policy",
                "no-referrer"
            )

        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


folder = Path(__file__).resolve().parent

server = ThreadingHTTPServer(
    ("127.0.0.1", 8443),
    LabHandler
)

context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)

context.minimum_version = ssl.TLSVersion.TLSv1_2

context.load_cert_chain(
    certfile=str(folder / "cert.pem"),
    keyfile=str(folder / "key.pem")
)

server.socket = context.wrap_socket(
    server.socket,
    server_side=True
)

print("ReconX HTTPS Lab running on port 8443")
print("Hardened mode:", args.hardened)

server.serve_forever()
