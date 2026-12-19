"""Check the public endpoint the way a remote AI client reaches it."""

import asyncio
import socket
import ssl
from contextlib import suppress
from dataclasses import dataclass
from ipaddress import IPv4Address, IPv4Network, IPv6Address, IPv6Network, ip_address

import httpx
from fastapi import HTTPException

PUBLIC_RESOLVERS = ("https://1.1.1.1/dns-query", "https://8.8.8.8/resolve")
DNS_RECORD_TYPES = {"A": 1, "AAAA": 28}
DNS_ANSWERED = (0, 3)  # NOERROR and NXDOMAIN. Any other status says nothing about the name.
ATTEMPTS = 3
ATTEMPT_SECONDS = 15
PAUSE_SECONDS = 1

type Address = IPv4Address | IPv6Address


@dataclass(frozen=True)
class ProbeNetwork:
    """Where the self-check looks up and reaches the public hostname."""

    resolvers: tuple[str, ...] = PUBLIC_RESOLVERS
    tls: ssl.SSLContext | bool = True
    port: int = 443
    # Non-public ranges that count as a valid ingress. Empty for real internet sharing.
    allowed_ingress: tuple[IPv4Network | IPv6Network, ...] = ()


@dataclass(frozen=True)
class Route:
    """How one probe attempt reaches the hostname. No address means system DNS."""

    label: str
    address: Address | None = None


class NoPublicAddress(Exception):
    pass


class PinnedTransport(httpx.AsyncHTTPTransport):
    """Connect to one ingress address; keep Host, SNI and certificate checks on the hostname."""

    def __init__(self, address: Address, network: ProbeNetwork):
        super().__init__(verify=network.tls, trust_env=False)
        self.address = str(address)
        self.port = network.port

    async def handle_async_request(self, request):
        request.extensions = {**request.extensions, "sni_hostname": request.url.host}
        request.url = request.url.copy_with(host=self.address, port=self.port)
        return await super().handle_async_request(request)


async def system_addresses(host: str) -> list[Address]:
    try:
        found = await asyncio.get_running_loop().getaddrinfo(host, 443, type=socket.SOCK_STREAM)
    except OSError:
        return []
    return [ip_address(entry[4][0]) for entry in found]


async def public_addresses(host: str, network: ProbeNetwork) -> list[Address] | None:
    """Look the hostname up over DNS-over-HTTPS. None means no resolver could answer."""
    async with httpx.AsyncClient(verify=network.tls, trust_env=False, timeout=3) as client:
        for resolver in network.resolvers:
            try:
                for name, number in DNS_RECORD_TYPES.items():
                    reply = await client.get(
                        resolver,
                        params={"name": host, "type": name},
                        headers={"Accept": "application/dns-json"},
                    )
                    reply.raise_for_status()
                    body = reply.json()
                    if body["Status"] not in DNS_ANSWERED:
                        raise ValueError("The resolver could not answer")
                    answers = body.get("Answer") or []
                    found = [ip_address(a["data"]) for a in answers if a["type"] == number]
                    if found:
                        return found
                return []
            except httpx.HTTPError, ValueError, KeyError, TypeError, AttributeError:
                continue
    return None


async def choose_route(host: str, network: ProbeNetwork, attempt: int = 0) -> Route:
    """Prefer system DNS unless it hides the public ingress from this PC.

    Tailscale MagicDNS and split-horizon DNS answer with the PC's own private address, which
    says nothing about whether the internet can reach the hostname.
    """
    local = await system_addresses(host)
    if local and all(address.is_global for address in local):
        return Route("system DNS")
    found = await public_addresses(host, network)
    if found is None:
        return Route("system DNS, because public DNS did not answer")
    ingress = [
        address
        for address in found
        if address.is_global or any(address in allowed for allowed in network.allowed_ingress)
    ]
    if not ingress:
        raise NoPublicAddress
    return Route("public DNS", ingress[attempt % len(ingress)])


def probe_client(route: Route, network: ProbeNetwork) -> httpx.AsyncClient:
    transport = (
        PinnedTransport(route.address, network)
        if route.address
        else httpx.AsyncHTTPTransport(verify=network.tls, trust_env=False)
    )
    return httpx.AsyncClient(
        transport=transport, trust_env=False, timeout=5, follow_redirects=False
    )


async def _probe_once(client, public, probe_token):
    auth = public.oauth
    issuer_url = auth.issuer
    resource = auth.resource
    metadata_url = auth.resource_metadata_url
    issuer_meta_url = auth.issuer_metadata_url
    accept = {"Accept": "application/json, text/event-stream"}
    init_payload = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2025-03-26",
            "capabilities": {},
            "clientInfo": {"name": "lab-probe", "version": "1.0"},
        },
    }
    challenge = await client.post(resource, json=init_payload, headers=accept)
    if challenge.status_code != 401 or metadata_url not in challenge.headers.get(
        "www-authenticate", ""
    ):
        return (
            f"Unauthenticated MCP challenge returned HTTP {challenge.status_code}"
            " instead of 401 with resource_metadata"
        )
    info = await client.get(metadata_url)
    if info.status_code != 200:
        return f"Resource metadata {auth.resource_metadata_path} returned HTTP {info.status_code}"
    info_json = info.json()
    if info_json.get("resource") != resource or info_json.get("authorization_servers") != [
        issuer_url
    ]:
        return "Resource metadata does not match configured public URL"
    issuer = await client.get(issuer_meta_url)
    if issuer.status_code != 200:
        return f"OAuth metadata {auth.issuer_metadata_path} returned HTTP {issuer.status_code}"
    issuer_json = issuer.json()
    if (
        issuer_json.get("issuer") != issuer_url
        or issuer_json.get("authorization_endpoint") != issuer_url + "/authorize"
        or issuer_json.get("token_endpoint") != issuer_url + "/token"
    ):
        return "OAuth authorization server metadata does not match configured public URL"
    auth_headers = {**accept, "Authorization": f"Bearer {probe_token}"}
    init = await client.post(resource, json=init_payload, headers=auth_headers)
    if init.status_code != 200:
        hint = " (proxy may be stripping Authorization)" if init.status_code == 401 else ""
        return f"Authenticated MCP initialize returned HTTP {init.status_code}{hint}"
    init_json = init.json()
    if not isinstance(init_json.get("result"), dict) or "serverInfo" not in init_json["result"]:
        return "Authenticated MCP initialize returned invalid JSON-RPC response"
    sid = init.headers.get("mcp-session-id")
    session_headers = {**auth_headers, "mcp-session-id": sid} if sid else auth_headers
    try:
        notif = await client.post(
            resource,
            json={"jsonrpc": "2.0", "method": "notifications/initialized"},
            headers=session_headers,
        )
        if notif.status_code not in (200, 202, 204):
            return f"MCP notifications/initialized returned HTTP {notif.status_code}"
        listed = await client.post(
            resource,
            json={"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
            headers=session_headers,
        )
        if listed.status_code != 200:
            hint = " (proxy may be dropping mcp-session-id)" if listed.status_code == 404 else ""
            return f"Authenticated MCP tools/list returned HTTP {listed.status_code}{hint}"
        listed_json = listed.json()
        if not isinstance(listed_json.get("result", {}).get("tools"), list):
            return "Authenticated MCP tools/list returned invalid tool list"
    finally:
        if sid:
            with suppress(httpx.HTTPError):
                await client.delete(resource, headers=session_headers)
    return None


async def verify(public, network: ProbeNetwork):
    """Verify DNS, TLS, OAuth discovery, and an authenticated MCP round-trip."""
    host = public.oauth.origin.removeprefix("https://")
    last_error = "unreachable"
    route = None
    activity_log = public.oauth.service.activity_log
    try:
        for attempt in range(ATTEMPTS):
            if attempt:
                await asyncio.sleep(PAUSE_SECONDS)
            # A new token each time, so a slow attempt cannot leave the next one an expired token.
            probe_token = public.oauth.start_probe(ttl=ATTEMPT_SECONDS + 5)
            try:
                async with asyncio.timeout(ATTEMPT_SECONDS):
                    route = await choose_route(host, network, attempt)
                    async with probe_client(route, network) as client:
                        error = await _probe_once(client, public, probe_token)
                if error is None:
                    activity_log.write(
                        category="tunnel",
                        event="tunnel.probe_passed",
                        outcome="ok",
                        surface="web_mcp",
                        target=public.oauth.resource,
                        message=f"Public MCP self-check passed ({public.oauth.resource})",
                        details={"attempt": attempt + 1, "route": route.label},
                    )
                    return
                last_error = error
            except NoPublicAddress:
                last_error = "public DNS has no public address for this hostname"
            except httpx.TimeoutException, TimeoutError:
                last_error = f"connection timed out using {route.label if route else 'DNS'}"
            except httpx.HTTPError as exc:
                last_error = f"{type(exc).__name__} using {route.label}"
            except ValueError, AttributeError:
                last_error = "invalid JSON response"
    finally:
        public.oauth.clear_probe()
    activity_log.write(
        level="error",
        category="tunnel",
        event="tunnel.probe_failed",
        outcome="failed",
        surface="web_mcp",
        target=public.oauth.resource,
        message=f"Public MCP self-check failed: {last_error}",
        details={
            "error": last_error,
            "external": public.external,
            "route": route.label if route else None,
        },
    )
    advice = (
        "Check DNS, HTTPS, firewall, and your proxy."
        if public.external
        else "Check DNS, HTTPS and the ngrok domain."
    )
    raise HTTPException(503, f"Public MCP check failed: {last_error}. {advice} Sharing stopped.")
