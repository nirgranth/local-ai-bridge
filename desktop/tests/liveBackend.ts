import { execFileSync, spawn, type ChildProcessWithoutNullStreams } from "node:child_process"
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs"
import { createServer } from "node:net"
import { tmpdir } from "node:os"
import { join, resolve } from "node:path"
import { createInterface, type Interface } from "node:readline"
import type { Page } from "@playwright/test"

export interface HostState {
  running: boolean
  port: number
  autoStart: boolean
  error: string | null
}

export interface RemoteTlsInfo {
  configPath: string
  port: number
  chainPath: string
  signerKeyPath: string
  url: string
  issuer: string
}

export function repoRootPath(): string {
  return resolve(process.cwd(), "..")
}

export function pythonExecutable(): string {
  return join(repoRootPath(), ".venv", "Scripts", "python.exe")
}

export function localTempDir(): string {
  const base = resolve(tmpdir())
  const parts = base.split(/[\\/]/).map(p => p.toLowerCase())
  const idx = parts.indexOf("appdata")
  if (idx >= 0 && (parts[idx + 1] !== "local" || parts[idx + 2] !== "temp")) {
    const localBase = process.env.LOCALAPPDATA || join(process.env.USERPROFILE || "", "AppData", "Local")
    const safe = join(localBase, "Temp")
    mkdirSync(safe, {recursive: true})
    return safe
  }
  return base
}

export function createTempDir(prefix: string): string {
  return mkdtempSync(join(localTempDir(), prefix))
}

export async function freePort(): Promise<number> {
  return new Promise<number>((ok, fail) => {
    const server = createServer()
    server.once("error", fail)
    server.listen(0, "127.0.0.1", () => {
      const addr = server.address()
      const port = typeof addr === "object" && addr ? addr.port : 0
      server.close(err => (err ? fail(err) : ok(port)))
    })
  })
}

export class LiveBackend {
  readonly dataDir: string
  readonly settingsPath: string
  readonly extraEnv: Record<string, string> = {}
  host: HostState = {running: false, port: 0, autoStart: true, error: null}
  private child: ChildProcessWithoutNullStreams | null = null
  private lines: Interface | null = null
  private pending: ((line: string) => void)[] = []
  private buffered: string[] = []
  private tempDirs: string[] = []
  private onReply?: (method: string, path: string, result: unknown) => void

  constructor(options?: {
    prefix?: string
    onReply?: (method: string, path: string, result: unknown) => void
  }) {
    this.dataDir = createTempDir(options?.prefix ?? "lab-e2e-")
    this.settingsPath = join(this.dataDir, "settings.json")
    this.tempDirs.push(this.dataDir)
    this.onReply = options?.onReply
  }

  trackTempDir(dir: string): string {
    this.tempDirs.push(dir)
    return dir
  }

  private cleanEnv(): NodeJS.ProcessEnv {
    const env: NodeJS.ProcessEnv = {}
    for (const [k, v] of Object.entries(process.env)) {
      if (!k.toUpperCase().startsWith("LAB_")) env[k] = v
    }
    env.LAB_DATA_DIR = this.dataDir
    for (const [k, v] of Object.entries(this.extraEnv)) {
      env[k] = v
    }
    return env
  }

  private nextLine(): Promise<string> {
    const ready = this.buffered.shift()
    if (ready !== undefined) return Promise.resolve(ready)
    return new Promise<string>((ok, fail) => {
      const timer = setTimeout(() => fail(new Error("Backend IPC timed out")), 20000)
      this.pending.push(line => {
        clearTimeout(timer)
        ok(line)
      })
    })
  }

  async start(port?: number): Promise<HostState> {
    if (this.child) return {...this.host}
    const targetPort = port ?? (this.host.port || 0)
    const child = spawn(
      pythonExecutable(),
      [join(repoRootPath(), "scripts", "pack_backend.py"), String(targetPort)],
      {
        cwd: repoRootPath(),
        env: this.cleanEnv(),
        stdio: ["pipe", "pipe", "pipe"],
      },
    )
    const lines = createInterface({input: child.stdout})
    this.child = child
    this.lines = lines
    this.pending = []
    this.buffered = []
    lines.on("line", line => {
      const resolver = this.pending.shift()
      if (resolver) resolver(line)
      else this.buffered.push(line)
    })
    const hello = JSON.parse(await this.nextLine()) as {ready?: boolean; port?: number; error?: string}
    if (!hello.ready || !hello.port) {
      await this.stop()
      this.host = {...this.host, running: false, error: hello.error || "Startup failed"}
      return {...this.host}
    }
    this.host = {...this.host, running: true, port: hello.port, error: null}
    return {...this.host}
  }

  async stop(): Promise<HostState> {
    const child = this.child
    const lines = this.lines
    this.child = null
    this.lines = null
    if (lines) lines.close()
    if (child) {
      child.stdin.end()
      await new Promise<void>(ok => {
        const timer = setTimeout(() => {
          child.kill()
          ok()
        }, 6000)
        child.once("exit", () => {
          clearTimeout(timer)
          ok()
        })
      })
    }
    this.host = {...this.host, running: false, error: null}
    return {...this.host}
  }

  async restart(port?: number): Promise<HostState> {
    const nextPort = port ?? this.host.port
    await this.stop()
    return this.start(nextPort)
  }

  async configure(port: number, autoStart: boolean): Promise<HostState> {
    writeFileSync(this.settingsPath, JSON.stringify({port, autoStart}), "utf8")
    const shouldRestart = this.host.running && this.host.port !== port
    this.host = {...this.host, port, autoStart, error: null}
    return shouldRestart ? this.restart(port) : {...this.host}
  }

  async request<T = unknown>(method: string, path: string, body?: unknown): Promise<T> {
    if (!this.child) throw new Error("Service is stopped.")
    this.child.stdin.write(JSON.stringify({method, path, body}) + "\n")
    const reply = JSON.parse(await this.nextLine()) as {result?: T; error?: string}
    if (reply.error !== undefined) throw new Error(reply.error)
    const result = (reply.result ?? null) as T
    this.onReply?.(method, path, result)
    return result
  }

  readLogFile(): string {
    try {
      return readFileSync(join(this.dataDir, "bridge.log"), "utf8")
    } catch {
      return ""
    }
  }

  async expose(page: Page): Promise<void> {
    await page.exposeFunction(
      "__labInvoke",
      async (command: string, args?: Record<string, unknown>) => {
        if (command === "service_status") return {...this.host}
        if (command === "start_service") return this.start()
        if (command === "stop_service") return this.stop()
        if (command === "restart_service") return this.restart()
        if (command === "configure_service") {
          return this.configure(Number(args?.port), Boolean(args?.autoStart))
        }
        if (command === "request" && typeof args?.method === "string" && typeof args?.path === "string") {
          return this.request(args.method, args.path, args.body)
        }
        throw new Error(`Unsupported command: ${command}`)
      },
    )
    await page.addInitScript(() => {
      Object.assign(window, {
        isTauri: true,
        __TAURI_INTERNALS__: {
          invoke: (command: string, args?: unknown) =>
            (window as unknown as {__labInvoke: (c: string, a?: unknown) => Promise<unknown>}).__labInvoke(
              command,
              args,
            ),
        },
      })
    })
  }

  setupRemoteTls(mcpClientId: string): RemoteTlsInfo {
    const tlsDir = join(this.dataDir, "tls")
    mkdirSync(tlsDir, {recursive: true})
    const script = `
import json, socket, sys
from datetime import UTC, datetime, timedelta
from ipaddress import IPv4Address
from pathlib import Path
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization as ser
from cryptography.hazmat.primitives.asymmetric import rsa

tls_dir = Path(sys.argv[1])
client_id = sys.argv[2]
tls = rsa.generate_private_key(65537, 2048)
signer = rsa.generate_private_key(65537, 2048)
pem = ser.Encoding.PEM
now = datetime.now(UTC)
name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "localhost")])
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
verify_pub = tls_dir / "verify.pem"
verify_pub.write_bytes(signer.public_key().public_bytes(pem, ser.PublicFormat.SubjectPublicKeyInfo))
signer_priv = tls_dir / "signer.key"
signer_priv.write_bytes(signer.private_bytes(pem, ser.PrivateFormat.PKCS8, ser.NoEncryption()))
chain = tls_dir / "chain.pem"
chain.write_bytes(cert.public_bytes(pem))
tls_key = tls_dir / "tls.key"
tls_key.write_bytes(tls.private_bytes(pem, ser.PrivateFormat.PKCS8, ser.NoEncryption()))
with socket.socket() as sock:
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
url = f"https://127.0.0.1:{port}"
issuer = "https://identity.example.org"
config = tls_dir / "remote.json"
config.write_text(json.dumps({
    "issuer": issuer,
    "port": port,
    "resource": url + "/mcp",
    "tls_certificate": str(chain),
    "tls_private_key": str(tls_key),
    "signing_public_key": str(verify_pub),
    "bindings": [{"subject": "e2e-operator", "client_id": "e2e-client", "mcp_client_id": client_id}],
}), encoding="utf-8")
print(json.dumps({
    "configPath": str(config),
    "port": port,
    "chainPath": str(chain),
    "signerKeyPath": str(signer_priv),
    "url": url,
    "issuer": issuer,
}))
`
    const raw = execFileSync(pythonExecutable(), ["-c", script, tlsDir, mcpClientId], {
      encoding: "utf8",
    })
    const info = JSON.parse(raw.trim()) as RemoteTlsInfo
    this.extraEnv.LAB_MCP_TLS_CONFIG = info.configPath
    return info
  }

  callRemoteMcp(tls: RemoteTlsInfo, calls: {name: string; arguments: Record<string, unknown>}[]): unknown[] {
    const script = `
import json, ssl, sys, uuid
from datetime import UTC, datetime
from pathlib import Path
import httpx, jwt
from cryptography.hazmat.primitives import serialization as ser

info = json.loads(sys.argv[1])
calls = json.loads(sys.argv[2])
signer = ser.load_pem_private_key(Path(info["signerKeyPath"]).read_bytes(), password=None)
now = int(datetime.now(UTC).timestamp())
token = jwt.encode(
    {
        "sub": "e2e-operator",
        "iss": info["issuer"],
        "aud": info["url"] + "/mcp",
        "exp": now + 300,
        "iat": now,
        "client_id": "e2e-client",
        "scope": "mcp:tools",
        "jti": uuid.uuid4().hex,
    },
    signer,
    algorithm="RS256",
    headers={"typ": "at+jwt"},
)
ctx = ssl.create_default_context(cafile=info["chainPath"])
out = []
with httpx.Client(
    base_url=info["url"],
    verify=ctx,
    trust_env=False,
    headers={"Authorization": "Bearer " + token, "Accept": "application/json, text/event-stream"},
) as http:
    for idx, call in enumerate(calls, 1):
        resp = http.post(
            "/mcp",
            json={"jsonrpc": "2.0", "id": idx, "method": "tools/call", "params": call},
        )
        resp.raise_for_status()
        out.append(resp.json())
print(json.dumps(out))
`
    const raw = execFileSync(pythonExecutable(), ["-c", script, JSON.stringify(tls), JSON.stringify(calls)], {
      encoding: "utf8",
    })
    return JSON.parse(raw.trim()) as unknown[]
  }

  async cleanup(): Promise<void> {
    await this.stop()
    for (const dir of this.tempDirs.reverse()) {
      rmSync(dir, {recursive: true, force: true})
    }
    this.tempDirs = []
  }
}
