import { spawn, type ChildProcessWithoutNullStreams } from "node:child_process"
import { createInterface } from "node:readline"
import { expect, test } from "@playwright/test"
import { createTempDir, pythonExecutable, repoRootPath } from "./liveBackend"
import { rmSync } from "node:fs"

interface ConsentHarnessInfo {
  authorize_url: string
  callback_url: string
  pairing_code: string
  client_id: string
  state: string
}

test("browser preserves consent Origin and session through the real OAuth form", async ({browser}) => {
  const dataDir = createTempDir("lab-consent-e2e-")
  const serverScript = `
import base64, hashlib, json, socket, ssl, sys, threading
from datetime import UTC, datetime, timedelta
from ipaddress import IPv4Address
from pathlib import Path
from http.server import BaseHTTPRequestHandler, HTTPServer
import uvicorn
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization as ser
from cryptography.hazmat.primitives.asymmetric import rsa
from local_ai_bridge.database import connect, initialize, transaction
from local_ai_bridge.mcp_server.server import MCPService
from local_ai_bridge.web_mcp import clients as web_clients
from local_ai_bridge.web_mcp.tunnel import Public

data_dir = Path(sys.argv[1])
db_path = data_dir / "bridge.sqlite3"
initialize(db_path)
svc = MCPService(db_path)

tls = rsa.generate_private_key(65537, 2048)
pem = ser.Encoding.PEM
now = datetime.now(UTC)
name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "127.0.0.1")])
cert = (
    x509.CertificateBuilder()
    .issuer_name(name)
    .subject_name(name)
    .public_key(tls.public_key())
    .serial_number(1)
    .not_valid_before(now - timedelta(minutes=1))
    .not_valid_after(now + timedelta(hours=1))
    .add_extension(
        x509.SubjectAlternativeName([x509.IPAddress(IPv4Address("127.0.0.1"))]),
        critical=False,
    )
    .sign(tls, hashes.SHA256())
)
cert_path = data_dir / "tls.pem"
key_path = data_dir / "tls.key"
cert_path.write_bytes(cert.public_bytes(pem))
key_path.write_bytes(tls.private_bytes(pem, ser.PrivateFormat.PKCS8, ser.NoEncryption()))

received = {}
class CallbackHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path.startswith("/callback"):
            received["path"] = self.path
        self.send_response(200 if self.path.startswith("/callback") else 404)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.end_headers()
        if self.path.startswith("/callback"):
            self.wfile.write(b"Callback received")
    def log_message(self, format, *args):
        return

cb_server = HTTPServer(("127.0.0.1", 0), CallbackHandler)
cb_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
cb_ctx.load_cert_chain(str(cert_path), str(key_path))
cb_server.socket = cb_ctx.wrap_socket(cb_server.socket, server_side=True)
cb_url = f"https://127.0.0.1:{cb_server.server_port}/callback"
threading.Thread(target=cb_server.serve_forever, daemon=True).start()

oauth_sock = socket.socket()
oauth_sock.bind(("127.0.0.1", 0))
oauth_port = oauth_sock.getsockname()[1]
origin = f"https://127.0.0.1:{oauth_port}"

with connect(db_path) as db, transaction(db):
    cid = "00000000-0000-4000-8000-000000000042"
    db.execute("INSERT INTO mcp_clients(id, label, subject) VALUES(?, 'ConsentE2E', ?)", (cid, "web:" + cid))
    client_id = web_clients.write_pair(db, cid, web_clients.Pair())["client_id"]

public = Public(origin, svc, external=True, redirect_uris=[cb_url])

async def tls_proxy_app(scope, receive, send):
    if scope["type"] == "http":
        headers = [(k, v) for k, v in scope.get("headers", []) if k.lower() != b"x-forwarded-proto"]
        headers.append((b"x-forwarded-proto", b"https"))
        scope = {**scope, "headers": headers}
    await public(scope, receive, send)

pairing_code = public.oauth.pair(cid)
verifier = "V" * 64
challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip("=")
state = "e2e-oauth-state"

server = uvicorn.Server(
    uvicorn.Config(
        tls_proxy_app,
        ssl_certfile=str(cert_path),
        ssl_keyfile=str(key_path),
        access_log=False,
        lifespan="off",
        http="h11",
        ws="none",
    )
)
thread = threading.Thread(target=lambda: server.run(sockets=[oauth_sock]), daemon=True)
thread.start()
import time
while not server.started:
    time.sleep(0.02)

from urllib.parse import urlencode
params = urlencode({
    "client_id": client_id,
    "redirect_uri": cb_url,
    "response_type": "code",
    "state": state,
    "code_challenge": challenge,
    "code_challenge_method": "S256",
    "resource": origin + "/mcp",
})
print(json.dumps({
    "authorize_url": f"{origin}/authorize?{params}",
    "callback_url": cb_url,
    "pairing_code": pairing_code,
    "client_id": client_id,
    "state": state,
}), flush=True)

sys.stdin.readline()
print(json.dumps({"received_path": received.get("path", "")}), flush=True)
server.should_exit = True
thread.join(5)
cb_server.shutdown()
oauth_sock.close()
`
  const child: ChildProcessWithoutNullStreams = spawn(
    pythonExecutable(),
    ["-c", serverScript, dataDir],
    {cwd: repoRootPath(), stdio: ["pipe", "pipe", "pipe"]},
  )
  let stderr = ""
  child.stderr.on("data", chunk => { stderr += chunk.toString() })
  const rl = createInterface({input: child.stdout})
  const nextLine = () => new Promise<string>((ok, fail) => {
    const timer = setTimeout(() => fail(new Error("Consent harness timed out: " + stderr)), 15000)
    rl.once("line", line => { clearTimeout(timer); ok(line) })
  })
  const context = await browser.newContext({ignoreHTTPSErrors: true})
  const page = await context.newPage()
  try {
    const info = JSON.parse(await nextLine()) as ConsentHarnessInfo
    await page.goto(info.authorize_url)
    const cookies = await context.cookies(new URL(info.authorize_url).origin)
    expect(cookies[0]).toMatchObject({
      name: "__Host-lab-session",
      secure: true,
      httpOnly: true,
    })
    await page.getByLabel("One-time pairing code").fill(info.pairing_code)
    await page.getByRole("button", {name: "Authorize this connection"}).click()
    await expect(page).toHaveURL(url => url.origin + url.pathname === info.callback_url && url.searchParams.has("code") && url.searchParams.get("state") === info.state)
    await expect(page.locator("body")).toHaveText("Callback received")

    child.stdin.write("done\n")
    const result = JSON.parse(await nextLine()) as {received_path: string}
    expect(result.received_path).toContain("/callback?code=")
    expect(result.received_path).toContain(`state=${info.state}`)
  } finally {
    rl.close()
    await context.close()
    if (child.exitCode === null) {
      child.stdin.end()
      await new Promise<void>(ok => {
        const timer = setTimeout(() => { child.kill(); ok() }, 5000)
        child.once("exit", () => { clearTimeout(timer); ok() })
      })
    }
    rmSync(dataDir, {recursive: true, force: true})
  }
})
