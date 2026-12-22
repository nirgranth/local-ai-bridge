"""Single-tunnel OAuth issuer for web MCP clients (Gemini, Claude, ChatGPT, and custom)."""

import base64
import hashlib
import html
import re
import secrets
import time
from urllib.parse import parse_qsl, unquote_plus, urlencode

from mcp.server.auth.handlers.revoke import RevocationHandler
from mcp.server.auth.handlers.token import TokenHandler
from mcp.server.auth.middleware.client_auth import ClientAuthenticator
from mcp.server.auth.provider import AccessToken, AuthorizationCode, RefreshToken, TokenError
from mcp.server.auth.routes import build_metadata
from mcp.server.auth.settings import ClientRegistrationOptions, RevocationOptions
from mcp.shared.auth import OAuthClientInformationFull, OAuthToken
from pydantic import AnyHttpUrl
from starlette.requests import Request
from starlette.responses import HTMLResponse, JSONResponse, Response
from starlette.routing import Route, Router

from ..activity_log import UNTRUSTED_STR_LEN, client_ip_from_scope
from ..database import connect, transaction
from ..mcp_server.management import audit
from .clients import active, reveal

# Built-in OAuth redirect callbacks for major AI MCP web clients.
CALLBACKS = (
    # Google Gemini Connected Apps
    re.compile(
        r"https://oauth-redirect(?:-sandbox|-test)?\.googleusercontent\.com/"
        r"(?:r|a)/[A-Za-z0-9_~.-]+"
    ),
    # Anthropic Claude web / desktop connectors
    re.compile(r"https://claude\.(?:ai|com)/api/mcp/auth_callback(?:/[A-Za-z0-9_~.-]*)?"),
    # OpenAI ChatGPT / Platform MCP connectors
    re.compile(
        r"https://(?:chatgpt\.com|chat\.openai\.com)/connector_platform_oauth_redirect"
        r"(?:/[A-Za-z0-9_~.-]*)?"
    ),
    re.compile(r"https://platform\.openai\.com/apps-manage/oauth(?:/[A-Za-z0-9_~.-]*)?"),
    # Perplexity & VS Code MCP OAuth redirects
    re.compile(r"https://(?:www\.)?perplexity\.ai/api/mcp/auth_callback(?:/[A-Za-z0-9_~.-]*)?"),
    re.compile(r"https://vscode\.dev/redirect"),
)
SCOPES = ["mcp:tools", "offline_access"]
COOKIE = "__Host-lab-session"
FORM = """<!doctype html><html lang="en"><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Authorize AI Client · Local AI Bridge</title>
<style>body{font:16px/1.55 system-ui;color:#112940;background:#f4f7fa;margin:0}
main{margin:10vh auto;padding:2rem;max-width:28rem;background:white;border-radius:16px}
strong{color:#006d63}input,button{display:block;font:inherit;padding:12px;border-radius:8px;
border:1px solid #acbecb;margin-top:10px}input{width:100%;box-sizing:border-box}
button{background:#006d63;color:white;cursor:pointer}small{color:#52677a}
</style><main><strong>Local AI Bridge</strong><h1>Authorize AI Client</h1>
<p>Only continue if you just added this address in your AI client (Gemini, Claude, ChatGPT, or
another MCP connector). This grants access to the workspaces and permissions selected in Local AI
Bridge.</p>
<form action="__ACTION__" method="post" autocomplete="off">
<label>One-time pairing code from Local AI Bridge<input type="password" name="pair" required
maxlength="64" autocomplete="off"></label>
<p><small>Use MCP connections → Setup details on your PC. Never enter an AI account password,
API key or client secret here.</small></p>
<button type="submit">Authorize this connection</button></form>
<p>Close this tab to cancel.</p></main></html>"""


# A browser may apply form-action to every hop of a provider's callback chain.
# Finish the local form submission first, then navigate to the validated callback.
HANDOFF = """<!doctype html><html lang="en"><meta charset="utf-8">
<meta name="referrer" content="no-referrer">
<meta http-equiv="refresh" content="0;url={callback}">
<title>Returning to AI Client</title>
<main><h1>Approved</h1><p>Returning to your AI client…</p>
<a href="{callback}" rel="noreferrer">Continue</a></main></html>"""


def random_key():
    return secrets.token_urlsafe(32)


def digest(text):
    return hashlib.sha256(text.encode()).digest()


def allowed_callback(callback: str, extra: tuple[str, ...] = ()) -> bool:
    if not callback or callback.split("/")[-1] in (".", ".."):
        return False
    if callback in extra:
        return True
    return any(pattern.fullmatch(callback) for pattern in CALLBACKS)


class Issuer:
    def __init__(self, origin, service, base_path="", extra_callbacks=()):
        self.origin = origin
        self.base_path = base_path
        self.extra_callbacks = tuple(extra_callbacks)
        self.issuer = origin + base_path
        self.resource = self.issuer + "/mcp"
        self.resource_metadata_path = f"/.well-known/oauth-protected-resource{base_path}/mcp"
        self.resource_metadata_fallback_path = f"/.well-known/oauth-protected-resource{base_path}"
        self.issuer_metadata_path = f"/.well-known/oauth-authorization-server{base_path}"
        self.resource_metadata_url = origin + self.resource_metadata_path
        self.issuer_metadata_url = origin + self.issuer_metadata_path
        self.service = service
        self.pairs = {}
        self.pending = {}
        self.codes = {}
        self.probe: tuple[bytes, float] | None = None
        self.enabled = True
        self.routes = Router(
            [
                Route(self.issuer_metadata_path, self.metadata),
                Route(self.resource_metadata_path, self.resource_info),
                Route(self.resource_metadata_fallback_path, self.resource_info),
                Route(f"{base_path}/authorize", self.authorize),
                Route(f"{base_path}/consent", self.consent, methods=["POST"]),
                Route(f"{base_path}/token", self.exchange, methods=["POST"]),
                Route(f"{base_path}/revoke", self.exchange, methods=["POST"]),
            ],
            redirect_slashes=False,
        )

    def _log(
        self,
        *,
        level="info",
        category="oauth",
        event: str,
        outcome: str,
        message: str,
        actor: str | None = None,
        target: str | None = None,
        details: dict | None = None,
    ) -> None:
        self.service.activity_log.write(
            level=level,
            category=category,
            event=event,
            outcome=outcome,
            actor=actor,
            surface="web_mcp",
            target=target,
            message=message,
            details=details,
            text_limit=UNTRUSTED_STR_LEN,
        )

    def start_probe(self, ttl: float = 20.0) -> str:
        token = random_key()
        self.probe = (digest(token), time.time() + ttl)
        return token

    def clear_probe(self) -> None:
        self.probe = None

    def is_probe_token(self, token: str) -> bool:
        if not token or not self.probe:
            return False
        probe_digest, probe_exp = self.probe
        return probe_exp > time.time() and secrets.compare_digest(probe_digest, digest(token))

    def purge(self):
        now = time.time()
        self.pending = {k: v for k, v in self.pending.items() if v[0] > now}
        self.codes = {k: v for k, v in self.codes.items() if v.expires_at > now}
        self.pairs = {k: v for k, v in self.pairs.items() if v[1] > now}

    def forget(self, cid):
        self.pairs.pop(cid, None)
        self.pending = {k: v for k, v in self.pending.items() if v[1] != cid}
        self.codes = {k: v for k, v in self.codes.items() if v.subject != cid}

    def pair(self, cid):
        self.purge()
        code = secrets.token_urlsafe(18)
        self.pairs[cid] = (digest(code), time.time() + 600)
        return code

    def linked(self):
        self.purge()
        with connect(self.service.database) as db:
            return [
                r[0]
                for r in db.execute(
                    "SELECT mcp_id FROM web_sessions WHERE resource=? AND refresh_until>? "
                    "ORDER BY mcp_id",
                    (self.resource, time.time()),
                )
            ]

    async def metadata(self, request):
        self._log(
            event="oauth.metadata",
            outcome="ok",
            message=f"Served authorization server metadata ({request.url.path})",
            details={"client_ip": client_ip_from_scope(request.scope), "path": request.url.path},
        )
        meta = build_metadata(
            AnyHttpUrl(self.issuer),
            None,
            ClientRegistrationOptions(enabled=False, valid_scopes=SCOPES),
            RevocationOptions(enabled=True),
        )
        data = meta.model_dump(mode="json", exclude_none=True)
        data.update(
            issuer=self.issuer,
            authorization_endpoint=f"{self.issuer}/authorize",
            token_endpoint=f"{self.issuer}/token",
            revocation_endpoint=f"{self.issuer}/revoke",
        )
        return JSONResponse(data)

    async def resource_info(self, request):
        self._log(
            event="oauth.resource_metadata",
            outcome="ok",
            message=f"Served protected resource metadata ({request.url.path})",
            details={"client_ip": client_ip_from_scope(request.scope), "path": request.url.path},
        )
        return JSONResponse(
            {
                "resource": self.resource,
                "authorization_servers": [self.issuer],
                "resource_name": "Local AI Bridge",
                "scopes_supported": SCOPES,
                "bearer_methods_supported": ["header"],
            }
        )

    async def authorize(self, request):
        self.purge()
        q = request.query_params
        ip = client_ip_from_scope(request.scope)
        callback = q.get("redirect_uri", "")
        reason = None
        if len(q.multi_items()) != len(q):
            reason = "duplicate_query_params"
        elif not allowed_callback(callback, self.extra_callbacks):
            reason = "disallowed_redirect_uri"
        elif q.get("response_type") != "code":
            reason = "invalid_response_type"
        elif q.get("code_challenge_method") != "S256":
            reason = "invalid_code_challenge_method"
        elif not re.fullmatch(r"[a-zA-Z0-9_-]{43}", q.get("code_challenge", "")):
            reason = "invalid_code_challenge"
        elif q.get("resource", self.resource) != self.resource:
            reason = "resource_mismatch"
        elif q.get("scope", "").strip() and "mcp:tools" not in q["scope"].split():
            reason = "missing_mcp_scope"
        elif set(q.get("scope", "").split()) - set(SCOPES):
            reason = "unsupported_scope"
        elif not 1 <= len(q.get("state", "")) <= 2048:
            reason = "invalid_state"
        if reason:
            self._log(
                level="warning",
                category="auth",
                event="oauth.authorize_invalid",
                outcome="rejected",
                message=f"Rejected /authorize request ({reason})",
                details={
                    "client_ip": ip,
                    "reason": reason,
                    "client_id": q.get("client_id"),
                    "redirect_uri": callback,
                    "resource": q.get("resource"),
                    "status": 400,
                },
            )
            return Response("Invalid AI authorization request.", 400)
        with connect(self.service.database) as db:
            row = db.execute(
                """SELECT w.mcp_id FROM web_clients w JOIN mcp_clients m
                ON w.mcp_id=m.id WHERE w.client_id=? AND m.revoked_at IS NULL""",
                (q.get("client_id"),),
            ).fetchone()
        if not row:
            self._log(
                level="warning",
                category="auth",
                event="oauth.unknown_client",
                outcome="rejected",
                message=f"Unknown or revoked OAuth client_id on /authorize: {q.get('client_id')}",
                details={"client_ip": ip, "client_id": q.get("client_id"), "status": 400},
            )
            return Response("Unknown AI connection. Check the Client ID in Local AI Bridge.", 400)
        ip_key = ip or ""
        if ip_key and sum(1 for item in self.pending.values() if item[3] == ip_key) >= 16:
            self._log(
                level="warning",
                category="security",
                event="oauth.pending_limit",
                outcome="rejected",
                message="Too many pending OAuth authorization requests from one client",
                details={"client_ip": ip, "status": 429},
            )
            return Response(status_code=429)
        if len(self.pending) >= 128:
            oldest = min(self.pending.items(), key=lambda item: item[1][0])[0]
            self.pending.pop(oldest, None)
        session = random_key()
        self.pending[digest(session)] = (time.time() + 600, row[0], dict(q), ip_key, 0)
        self._log(
            category="auth",
            event="oauth.authorize_form",
            outcome="ok",
            target=row[0],
            message=f"Served consent form for client_id={q.get('client_id')}",
            details={
                "client_ip": ip,
                "client_id": q.get("client_id"),
                "redirect_uri": callback,
            },
        )
        response = HTMLResponse(FORM.replace("__ACTION__", f"{self.base_path}/consent"))
        response.set_cookie(
            COOKIE, session, max_age=600, secure=True, httponly=True, samesite="lax"
        )
        return response

    async def consent(self, request):
        ip = client_ip_from_scope(request.scope)
        if request.headers.get("origin") != self.origin:
            self._log(
                level="warning",
                category="security",
                event="oauth.consent_bad_origin",
                outcome="rejected",
                message="Rejected /consent due to Origin mismatch",
                details={"client_ip": ip, "origin": request.headers.get("origin"), "status": 403},
            )
            return Response(status_code=403)
        form = await request.form()
        self.purge()
        session = digest(request.cookies.get(COOKIE, ""))
        pending = self.pending.get(session)
        if not pending:
            self._log(
                level="warning",
                category="auth",
                event="oauth.consent_expired",
                outcome="rejected",
                message="Rejected /consent with missing or expired session cookie",
                details={"client_ip": ip, "status": 400},
            )
            return Response("Session expired. Start again from your AI client.", 400)
        exp, cid, q, ip_key, attempts = pending
        pair = self.pairs.get(cid)
        if not pair or not secrets.compare_digest(
            pair[0], digest(str(form.get("pair", "")).strip())
        ):
            if attempts + 1 >= 5:
                self.pending.pop(session, None)
            else:
                self.pending[session] = (exp, cid, q, ip_key, attempts + 1)
            self._log(
                level="warning",
                category="auth",
                event="oauth.pairing_failed",
                outcome="rejected",
                target=cid,
                message=f"Wrong or expired pairing code for client_id={q.get('client_id')}",
                details={"client_ip": ip, "client_id": q.get("client_id"), "status": 403},
            )
            return Response(
                "Wrong or expired code. Go back and copy a fresh code from Local AI Bridge.", 403
            )
        with connect(self.service.database) as db, transaction(db):
            row = active(db, cid)
            if not row or row["client_id"] != q["client_id"]:
                self._log(
                    level="warning",
                    category="auth",
                    event="oauth.client_inactive",
                    outcome="rejected",
                    target=cid,
                    message="Client revoked or changed during OAuth consent",
                    details={"client_ip": ip, "client_id": q.get("client_id"), "status": 403},
                )
                return Response(status_code=403)
            db.execute("DELETE FROM web_sessions WHERE mcp_id=?", (cid,))
            audit(db, "web_mcp.consent", cid)
        self.forget(cid)
        with self.service.lock:
            self.service.approvals.cancel(client_id=cid)
        code = random_key()
        self.codes[code] = AuthorizationCode(
            code=code,
            client_id=q["client_id"],
            scopes=q.get("scope", "").split() or ["mcp:tools"],
            expires_at=time.time() + 90,
            code_challenge=q["code_challenge"],
            redirect_uri=q["redirect_uri"],
            redirect_uri_provided_explicitly=True,
            resource=self.resource,
            subject=cid,
        )
        self._log(
            category="auth",
            event="oauth.consent_approved",
            outcome="ok",
            target=cid,
            message=f"Consent approved and authorization code issued for {q['client_id']}",
            details={
                "client_ip": ip,
                "client_id": q["client_id"],
                "redirect_uri": q["redirect_uri"],
            },
        )
        query = urlencode({"code": code, "state": q["state"]})
        callback = html.escape(q["redirect_uri"] + "?" + query, quote=True)
        response = HTMLResponse(HANDOFF.format(callback=callback))
        response.delete_cookie(COOKIE, secure=True, httponly=True)
        return response

    async def get_client(self, client_id):
        with connect(self.service.database) as db:
            row = db.execute(
                """SELECT w.* FROM web_clients w JOIN mcp_clients m
                ON w.mcp_id=m.id WHERE w.client_id=? AND m.revoked_at IS NULL""",
                (client_id,),
            ).fetchone()
        if row:
            return OAuthClientInformationFull(
                client_id=client_id,
                client_secret=reveal(row),
                redirect_uris=None,
                token_endpoint_auth_method="client_secret_post",
            )
        return None

    async def exchange(self, request):
        ip = client_ip_from_scope(request.scope)
        is_revoke = request.url.path == f"{self.base_path}/revoke"
        endpoint_name = "/revoke" if is_revoke else "/token"
        # Normalize Basic to the SDK's form representation, requiring exactly one method.
        try:
            pairs = parse_qsl(
                (await request.body()).decode(), keep_blank_values=True, max_num_fields=16
            )
            fields = dict(pairs)
            if len(pairs) != len(fields) or fields.get("resource", self.resource) != self.resource:
                self._log(
                    level="warning",
                    category="auth",
                    event="oauth.token_bad_request",
                    outcome="rejected",
                    message=(
                        f"Invalid {endpoint_name} request (duplicate fields or resource mismatch)"
                    ),
                    details={
                        "client_ip": ip,
                        "endpoint": endpoint_name,
                        "resource": fields.get("resource"),
                        "status": 400,
                    },
                )
                return JSONResponse({"error": "invalid_request"}, 400)
            auth = request.headers.getlist("authorization")
            if auth:
                if len(auth) != 1 or auth[0][:6].lower() != "basic " or "client_secret" in fields:
                    raise ValueError
                key, secret = base64.b64decode(auth[0][6:], validate=True).decode().split(":", 1)
                if fields.get("client_id", unquote_plus(key)) != unquote_plus(key):
                    raise ValueError
                fields.update(client_id=unquote_plus(key), client_secret=unquote_plus(secret))
        except ValueError, UnicodeError:
            self._log(
                level="warning",
                category="auth",
                event="oauth.token_invalid_auth",
                outcome="rejected",
                message=f"Malformed authentication on {endpoint_name}",
                details={"client_ip": ip, "endpoint": endpoint_name, "status": 401},
            )
            return JSONResponse({"error": "invalid_client"}, 401)
        if not fields.get("client_secret") or not fields.get("client_id"):
            self._log(
                level="warning",
                category="auth",
                event="oauth.token_missing_credentials",
                outcome="rejected",
                message=f"Missing client_id or client_secret on {endpoint_name}",
                details={
                    "client_ip": ip,
                    "endpoint": endpoint_name,
                    "client_id": fields.get("client_id") or None,
                    "status": 401,
                },
            )
            return JSONResponse({"error": "invalid_client"}, 401)
        if fields.get("grant_type") == "authorization_code" and not re.fullmatch(
            r"[a-zA-Z0-9._~-]{43,128}", fields.get("code_verifier", "")
        ):
            self._log(
                level="warning",
                category="auth",
                event="oauth.token_bad_verifier",
                outcome="rejected",
                message=f"Invalid PKCE code_verifier format for {fields.get('client_id')}",
                details={
                    "client_ip": ip,
                    "endpoint": endpoint_name,
                    "client_id": fields.get("client_id"),
                    "status": 400,
                },
            )
            return JSONResponse({"error": "invalid_grant"}, 400)
        self.purge()

        async def body():
            return {"type": "http.request", "body": urlencode(fields).encode(), "more_body": False}

        handler = RevocationHandler if is_revoke else TokenHandler
        response = await handler(self, ClientAuthenticator(self)).handle(
            Request(request.scope, body)
        )
        if response.status_code >= 400:
            err_code = "invalid_client" if response.status_code == 401 else "invalid_grant"
            self._log(
                level="warning",
                category="auth",
                event="oauth.token_failed",
                outcome="rejected",
                message=(
                    f"{endpoint_name} rejected ({err_code}) for client_id={fields.get('client_id')}"
                ),
                details={
                    "client_ip": ip,
                    "endpoint": endpoint_name,
                    "client_id": fields.get("client_id"),
                    "grant_type": fields.get("grant_type"),
                    "error": err_code,
                    "status": response.status_code,
                },
            )
            return JSONResponse({"error": err_code}, response.status_code)
        if not is_revoke:
            grant_type = fields.get("grant_type", "unknown")
            event_name = (
                "oauth.token_refreshed" if grant_type == "refresh_token" else "oauth.token_issued"
            )
            self._log(
                category="auth",
                event=event_name,
                outcome="ok",
                message=f"Issued token ({grant_type}) for client_id={fields.get('client_id')}",
                details={
                    "client_ip": ip,
                    "client_id": fields.get("client_id"),
                    "grant_type": grant_type,
                },
            )
        return response

    async def load_authorization_code(self, client, authorization_code):
        return self.codes.get(authorization_code)

    async def exchange_authorization_code(self, client, authorization_code):
        if self.codes.pop(authorization_code.code, None) is not authorization_code:
            raise TokenError("invalid_grant")
        return self.issue(authorization_code)

    def lookup(self, token, refresh):
        if not self.enabled:
            return None
        if not refresh and self.probe:
            probe_digest, probe_exp = self.probe
            if probe_exp > time.time() and secrets.compare_digest(probe_digest, digest(token)):
                return AccessToken(
                    token=token,
                    expires_at=int(probe_exp),
                    client_id="__lab_probe__",
                    subject="__lab_probe__",
                    resource=self.resource,
                    scopes=["mcp:tools"],
                )
        field = "refresh_digest" if refresh else "access_digest"
        with connect(self.service.database) as db:
            row = db.execute(
                f"""SELECT s.*, w.client_id FROM web_sessions s
                JOIN web_clients w ON w.mcp_id=s.mcp_id
                JOIN mcp_clients c ON c.id=s.mcp_id
                WHERE s.{field}=? AND s.resource=? AND c.revoked_at IS NULL""",
                (digest(token), self.resource),
            ).fetchone()
        if not row:
            return None
        expires = row["refresh_until" if refresh else "expires"]
        if expires <= time.time() or "mcp:tools" not in row["scopes"].split():
            return None
        model = RefreshToken if refresh else AccessToken
        return model(
            token=token,
            expires_at=expires,
            client_id=row["client_id"],
            subject=row["mcp_id"],
            resource=self.resource,
            scopes=row["scopes"].split(),
        )

    async def load_access_token(self, token):
        return self.lookup(token, False)

    async def load_refresh_token(self, client, refresh_token):
        return self.lookup(refresh_token, True)

    async def exchange_refresh_token(self, client, refresh_token, scopes):
        refresh_token.scopes = scopes
        return self.issue(refresh_token)

    def issue(self, grant):
        if not self.enabled or "mcp:tools" not in grant.scopes:
            raise TokenError("invalid_grant")
        now = int(time.time())
        access, refresh = random_key(), random_key()
        with connect(self.service.database) as db, transaction(db):
            row = active(db, grant.subject)
            if not row or row["client_id"] != grant.client_id:
                raise TokenError("invalid_grant")
            if isinstance(grant, RefreshToken):
                consumed = db.execute(
                    """DELETE FROM web_sessions WHERE mcp_id=?
                    AND refresh_digest=? AND refresh_until>? AND resource=?""",
                    (grant.subject, digest(grant.token), now, self.resource),
                )
                if consumed.rowcount != 1:
                    raise TokenError("invalid_grant")
            db.execute(
                """INSERT OR REPLACE INTO web_sessions
                (mcp_id,resource,access_digest,refresh_digest,scopes,expires,refresh_until)
                VALUES(?,?,?,?,?,?,?)""",
                (
                    grant.subject,
                    self.resource,
                    digest(access),
                    digest(refresh),
                    " ".join(grant.scopes),
                    now + 3600,
                    now + 30 * 86400,
                ),
            )
        self.forget(grant.subject)
        return OAuthToken(
            access_token=access,
            refresh_token=refresh,
            expires_in=3600,
            scope=" ".join(grant.scopes),
        )

    async def revoke_token(self, token):
        with connect(self.service.database) as db:
            db.execute("DELETE FROM web_sessions WHERE mcp_id=?", (token.subject,))
        self.forget(token.subject)
        with self.service.lock:
            self.service.approvals.cancel(client_id=token.subject)
        self._log(
            category="auth",
            event="oauth.token_revoked",
            outcome="ok",
            target=token.subject,
            message=f"Revoked OAuth token for client_id={token.client_id}",
            details={"client_id": token.client_id},
        )
