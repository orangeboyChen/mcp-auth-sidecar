import base64
from http.cookies import SimpleCookie
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import sys
import time
from urllib.error import HTTPError, URLError
from urllib.parse import parse_qs, urlencode, urlsplit
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener


class KeepRedirect(HTTPRedirectHandler):
    def redirect_request(self, *_):
        return None


BASE = os.environ["SMOKE_BASE_URL"]
ISSUER = "https://smoke.example.test/auth"
RESOURCE = "https://smoke.example.test/mcp"
REDIRECT = "http://127.0.0.1:49158/callback"
OPENER = build_opener(ProxyHandler({}), KeepRedirect())


def request(path, payload=None, *, form=False, headers=None):
    headers = dict(headers or {})
    if payload is None:
        body = None
    elif form:
        body = urlencode(payload).encode()
        headers["Content-Type"] = "application/x-www-form-urlencoded"
    else:
        body = json.dumps(payload).encode()
        headers["Content-Type"] = "application/json"
    req = Request(BASE + path, data=body, headers=headers)
    try:
        response = OPENER.open(req, timeout=5)
    except HTTPError as error:
        response = error
    with response:
        return response.code, response.headers, response.read()


def wait_for(label, check):
    for _ in range(45):
        try:
            if check():
                return
        except (URLError, TimeoutError):
            pass
        time.sleep(1)
    raise SystemExit(f"{label} did not become ready")


def check(label, condition):
    if not condition:
        raise SystemExit(f"Smoke check failed: {label}")


def invoke(token=None):
    headers = {
        "MCP-Protocol-Version": "2026-07-28",
        "Cookie": "client=synthetic",
        "Forwarded": "host=untrusted.example.test",
        "X-Forwarded-For": "203.0.113.5",
    }
    if token is not None:
        headers["Authorization"] = f"Bearer {token}"
    return request(
        "/mcp", {"jsonrpc": "2.0", "id": 1, "method": "tools/call"}, headers=headers
    )


def proxied(response):
    status, headers, body = response
    return (
        status == 200
        and headers.get("Mcp-Session-Id") == "smoke-session"
        and json.loads(body)["result"] == {"ok": True}
    )


def main():
    wait_for("PostgreSQL-backed sidecar", lambda: request("/readyz")[0] == 204)
    status, headers, _ = invoke()
    check("unauthorized request and metadata challenge", status == 401 and
          "resource_metadata" in headers.get("WWW-Authenticate", ""))
    check("the upstream key cannot authenticate at the sidecar", invoke(os.environ["UPSTREAM_API_KEY"])[0] == 401)

    status, _, raw = request("/.well-known/oauth-protected-resource/mcp")
    check("protected resource metadata", status == 200 and json.loads(raw)["resource"] == RESOURCE)
    status, _, raw = request("/.well-known/oauth-authorization-server/auth")
    check("authorization metadata", status == 200 and json.loads(raw)["issuer"] == ISSUER)
    status, _, raw = request("/auth/register", {
        "client_name": "Synthetic smoke client",
        "redirect_uris": [REDIRECT],
        "grant_types": ["authorization_code", "refresh_token"],
        "token_endpoint_auth_method": "none",
    })
    check("public client registration", status == 201)
    client_id = json.loads(raw)["client_id"]
    verifier = secrets.token_urlsafe(32)
    proof = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
    state = secrets.token_urlsafe(32)
    status, headers, raw = request("/auth/authorize?" + urlencode({
        "client_id": client_id, "redirect_uri": REDIRECT, "resource": RESOURCE,
        "response_type": "code", "code_challenge": proof, "code_challenge_method": "S256",
        "scope": "mcp:access", "state": state,
    }))
    session = re.search(rb'name="session" value="([a-zA-Z0-9_-]{43})"', raw)
    check("browser consent", status == 200 and session is not None)
    cookie = SimpleCookie(headers["Set-Cookie"])["__Host-mcp-auth"]
    check("secure browser cookie", cookie["secure"] and cookie["httponly"])
    browser_cookie = {"Cookie": f"{cookie.key}={cookie.value}"}
    status, headers, _ = request("/auth/oidc/start", {
        "session": session[1].decode(),
    }, form=True, headers=browser_cookie | {"Origin": "https://smoke.example.test"})
    check("redirect to external OIDC provider", status == 303)
    location = urlsplit(headers["Location"])
    check("provider authorization URL", location.netloc == "127.0.0.1:3443" and location.path == "/authorize")
    provider = parse_qs(location.query)
    check("OIDC PKCE", provider.get("code_challenge_method") == ["S256"])
    # Simulate a browser returning from the fixture provider with a code
    # bound to the nonce and PKCE challenge in the authorization request.
    code = provider["nonce"][0] + "." + provider["code_challenge"][0]
    status, headers, _ = request("/auth/oidc/callback?" + urlencode({
        "state": provider["state"][0], "code": code,
    }), headers=browser_cookie)
    check("verified OIDC callback", status == 303)
    query = parse_qs(urlsplit(headers["Location"]).query)
    check("issuer and state in authorization response", query.get("iss") == [ISSUER] and query.get("state") == [state])
    exchange = {
        "grant_type": "authorization_code", "code": query["code"][0],
        "client_id": client_id, "code_verifier": verifier, "resource": RESOURCE,
    }
    status, _, _ = request("/auth/token", exchange | {"resource": "https://wrong.example.test/mcp"}, form=True)
    check("incorrect resource refused", status == 400)
    status, _, raw = request("/auth/token", exchange, form=True)
    check("OAuth token exchange", status == 200)
    pair = json.loads(raw)
    check("OAuth-authenticated MCP call", proxied(invoke(pair["access_token"])))
    status, _, raw = request("/auth/token", {
        "grant_type": "refresh_token", "client_id": client_id,
        "refresh_token": pair["refresh_token"], "resource": RESOURCE,
    }, form=True)
    check("refresh works", status == 200)
    pair = json.loads(raw)
    Path(os.environ["SMOKE_TOKEN_FILE"]).write_text(json.dumps({"client_id": client_id, **pair}))
    print("Native container smoke passed for OIDC, OAuth PKCE, and upstream Bearer authentication.")


def smoke_pair():
    return json.loads(Path(os.environ["SMOKE_TOKEN_FILE"]).read_text())


def check_database_outage():
    wait_for("readiness to reject the database outage", lambda: request("/readyz")[0] == 503)
    check("liveness survives a database outage", request("/healthz")[0] == 204)
    check("anonymous access stays blocked", invoke()[0] == 401)
    check("OAuth access fails closed", invoke(smoke_pair()["access_token"])[0] == 503)


def check_database_recovery():
    wait_for("database recovery", lambda: request("/readyz")[0] == 204)
    pair = smoke_pair()
    check("OAuth access recovers", proxied(invoke(pair["access_token"])))
    status, _, _ = request("/auth/revoke", {
        "client_id": pair["client_id"], "token": pair["refresh_token"],
    }, form=True)
    check("revocation prevents subsequent access", status == 200 and invoke(pair["access_token"])[0] == 401)
    print("Native container smoke passed for database outage, recovery, and revocation.")


if __name__ == "__main__":
    if sys.argv[1:] == ["database-down"]:
        check_database_outage()
    elif sys.argv[1:] == ["database-restored"]:
        check_database_recovery()
    else:
        main()
