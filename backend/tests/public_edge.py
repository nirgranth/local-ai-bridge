"""A real public edge on loopback: an HTTPS reverse proxy plus a DNS-over-HTTPS resolver."""

import json
import socket
import ssl
import threading
import time
from contextlib import suppress
from datetime import UTC, datetime, timedelta
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler, ThreadingHTTPSServer
from ipaddress import ip_address, ip_network
from urllib.parse import parse_qs, urlsplit

import httpx
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives import serialization as ser
from cryptography.hazmat.primitives.asymmetric import rsa

from local_ai_bridge.web_mcp.probe import ProbeNetwork

LOCALHOST = "127.0.0.1"
WEB_API = "/api/v1/web-mcp"


def free_port():
    with socket.socket() as sock:
        sock.bind((LOCALHOST, 0))
        return sock.getsockname()[1]


def write_certificate(folder, host):
    """Issue a short-lived certificate for the public hostname and the loopback resolver."""
    key = rsa.generate_private_key(65537, 2048)
    name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, host)])
    try:
        public_name = x509.IPAddress(ip_address(host))
    except ValueError:
        public_name = x509.DNSName(host)
    now = datetime.now(UTC)
    certificate = (
        x509.CertificateBuilder()
        .issuer_name(name)
        .subject_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=1))
        .not_valid_after(now + timedelta(hours=1))
        .add_extension(
            x509.SubjectAlternativeName([public_name, x509.IPAddress(ip_address(LOCALHOST))]),
            critical=False,
        )
        .sign(key, hashes.SHA256())
    )
    folder.mkdir()
    certificate_path = folder / "edge.pem"
    key_path = folder / "edge.key"
    certificate_path.write_bytes(certificate.public_bytes(ser.Encoding.PEM))
    key_path.write_bytes(
        key.private_bytes(ser.Encoding.PEM, ser.PrivateFormat.PKCS8, ser.NoEncryption())
    )
    return certificate_path, key_path


class PublicEdge:
    """Publishes one hostname and forwards its HTTPS traffic to the dedicated local port."""

    def __init__(self, folder, host):
        self.host = host
        self.origin = "https://" + host
        self.upstream_port = free_port()
        self.published_addresses = [LOCALHOST]
        self.strip_authorization = False
        self.dns_queries = []
        self.dns_status = {}  # Resolver path -> DNS status to answer with, instead of success.
        self.slow_requests = []  # Seconds to hold each of the next requests.
        certificate, key = write_certificate(folder, host)
        self.tls = ssl.create_default_context(cafile=str(certificate))
        self.servers = [
            ThreadingHTTPSServer((LOCALHOST, 0), handler, certfile=certificate, keyfile=key)
            for handler in (self._proxy_handler(), self._dns_handler())
        ]

    def __enter__(self):
        for server in self.servers:
            threading.Thread(target=server.serve_forever, daemon=True).start()
        return self

    def __exit__(self, *_):
        for server in self.servers:
            server.shutdown()
            server.server_close()

    @property
    def network(self):
        proxy = self.servers[0]
        return ProbeNetwork(
            resolvers=(self.resolver("/dns-query"),),
            tls=self.tls,
            port=proxy.server_port,
            allowed_ingress=(ip_network("127.0.0.0/8"),),
        )

    def resolver(self, path):
        return f"https://{LOCALHOST}:{self.servers[1].server_port}{path}"

    def start(self, admin, network=None, **settings):
        """Point Local AI Bridge at this edge and ask it to share."""
        body = {
            "provider": "external",
            "domain": self.host,
            "port": self.upstream_port,
            **settings,
        }
        saved = admin.put(WEB_API + "/settings", json=body)
        assert saved.status_code == 200, saved.text
        admin.app.state.web_mcp.probe_network = network or self.network
        return admin.post(WEB_API + "/start")

    def upstream_client(self):
        """Talk to the dedicated port with the headers a trusted reverse proxy sends."""
        return httpx.Client(
            base_url=f"http://{LOCALHOST}:{self.upstream_port}",
            trust_env=False,
            timeout=30,
            headers={
                "Host": self.host,
                "X-Forwarded-Proto": "https",
                "Accept": "application/json, text/event-stream",
            },
        )

    def _proxy_handler(edge):
        class ReverseProxy(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def forward(self):
                body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
                if edge.slow_requests:
                    time.sleep(edge.slow_requests.pop(0))
                headers = {
                    name: value
                    for name, value in self.headers.items()
                    if name.lower() not in ("connection", "x-forwarded-proto")
                    and not (edge.strip_authorization and name.lower() == "authorization")
                }
                upstream = HTTPConnection(LOCALHOST, edge.upstream_port, timeout=30)
                try:
                    upstream.request(
                        self.command,
                        self.path,
                        body=body,
                        headers={**headers, "X-Forwarded-Proto": "https"},
                    )
                    reply = upstream.getresponse()
                    content = reply.read()
                finally:
                    upstream.close()
                self.send_response_only(reply.status)
                for name, value in reply.getheaders():
                    if name.lower() not in ("connection", "content-length", "transfer-encoding"):
                        self.send_header(name, value)
                self.send_header("Content-Length", str(len(content)))
                self.end_headers()
                # A caller that gave up on a slow request has closed its end.
                with suppress(ConnectionError, ssl.SSLError):
                    self.wfile.write(content)

            do_GET = do_POST = do_DELETE = forward

            def log_message(self, format, *args):
                return

        return ReverseProxy

    def _dns_handler(edge):
        class Resolver(BaseHTTPRequestHandler):
            def do_GET(self):
                url = urlsplit(self.path)
                status = edge.dns_status.get(url.path, 0)
                query = parse_qs(url.query)
                name, record = query["name"][0], query["type"][0]
                edge.dns_queries.append((name, record))
                published = edge.published_addresses if name == edge.host and not status else []
                version, number = (4, 1) if record == "A" else (6, 28)
                answers = [
                    {"name": name, "type": number, "TTL": 60, "data": address}
                    for address in published
                    if ip_address(address).version == version
                ]
                content = json.dumps({"Status": status, "Answer": answers}).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/dns-json")
                self.send_header("Content-Length", str(len(content)))
                self.end_headers()
                self.wfile.write(content)

            def log_message(self, format, *args):
                return

        return Resolver
