#!/usr/bin/env python3
"""
Browser sign-in for Claude Code or Codex through the Prisma AIRS AI Gateway.

The user signs in to their identity provider (IdP) in the browser, the way
a coding agent's own sign-in opens its website. This script receives the
result on its redirect URI, by default http://127.0.0.1:<port>/callback, and keeps the IdP's token for the
coding agent.

Commands
  python3 browser_sign_in.py login    sign in now (opens the browser)
  python3 browser_sign_in.py token    print the token (Claude Code apiKeyHelper,
                                      Codex auth or credential_export)
  python3 browser_sign_in.py header   print {"x-portkey-api-key": token}
                                      (for customHeadersHelper)
  python3 browser_sign_in.py logout   delete the saved token

Settings, read from environment variables (Claude Code passes the "env"
block of settings.json to this script), or from a file given with
--config FILE, one NAME=value per line (for Codex, which cannot pass
environment variables):
  AIGW_ISSUER     issuer URL of your IdP                        (required)
  AIGW_CLIENT_ID  client ID of the app you created in the IdP   (required)
  AIGW_SCOPE      scopes to request, for example
                  "openid profile offline_access completions.write"
  AIGW_CA_FILE    optional: a PEM certificate to trust as well, such as
                  your company's TLS-inspection certificate
  AIGW_REDIRECT_URI  the redirect URI registered in the IdP app, for example
                  http://127.0.0.1:53180/gateway-sign-in/callback (Claude Code's
                  format) or http://127.0.0.1:43127/callback (Codex's format).
                  Without a port, any free port is used (Microsoft Entra ID
                  accepts that). Default: http://127.0.0.1:8126/callback,
                  or 8127 or 8128 if that port is in use

The token is kept in the keychain on macOS, a DPAPI-encrypted file on
Windows, and on Linux the desktop or kernel keyring (Linux needs an extra
tool: see token_store.py). token_store.py must be in the same folder.

Python 3.8 or later, standard library only: nothing to install.
"""

import base64
import hashlib
import http.server
import json
import os
import secrets
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

import token_store
import webbrowser

def apply_config_file():
    """--config FILE: read the settings from FILE instead of environment
    variables, one NAME=value per line (lines starting with # are skipped).
    For coding agents that cannot pass environment variables to a helper,
    such as Codex. Values in the file replace environment variables."""
    if "--config" not in sys.argv:
        return ""
    i = sys.argv.index("--config")
    if i + 1 >= len(sys.argv):
        raise SystemExit("--config needs a file name")
    path = os.path.expanduser(sys.argv[i + 1])
    del sys.argv[i:i + 2]
    try:
        with open(path) as f:
            for line in f:
                line = line.strip()
                if line and not line.startswith("#") and "=" in line:
                    name, value = line.split("=", 1)
                    os.environ[name.strip()] = value.strip().strip('"')
    except OSError as e:
        raise SystemExit("Cannot read the --config file: %s" % e)
    return " --config " + path


CONFIG_ARG = apply_config_file()

ISSUER = os.environ.get("AIGW_ISSUER", "").rstrip("/")
CLIENT_ID = os.environ.get("AIGW_CLIENT_ID", "")
SCOPE = os.environ.get("AIGW_SCOPE", "openid profile offline_access")


def redirect_settings():
    """Host, ports to try and path of the redirect URI, from AIGW_REDIRECT_URI."""
    uri = os.environ.get("AIGW_REDIRECT_URI", "")
    if not uri:
        return "127.0.0.1", [8126, 8127, 8128], "/callback"
    u = urllib.parse.urlparse(uri)
    if u.scheme != "http" or u.hostname not in ("127.0.0.1", "localhost"):
        raise SystemExit("AIGW_REDIRECT_URI must start with http://127.0.0.1 or http://localhost")
    return u.hostname, [u.port] if u.port else [8126, 8127, 8128], u.path or "/"  # exactly as registered


REDIRECT_HOST, PORTS, REDIRECT_PATH = redirect_settings()


CA_FILE = os.environ.get("AIGW_CA_FILE", "")


def tls_context():
    """The usual certificate checks. With AIGW_CA_FILE set, also trust that
    certificate, for example your company's TLS-inspection certificate, and
    turn off Python's strict checks (on by default since Python 3.13), which
    reject the certificates many inspection proxies create for each site."""
    context = ssl.create_default_context()
    if CA_FILE:
        context.load_verify_locations(os.path.expanduser(CA_FILE))
        context.verify_flags &= ~ssl.VERIFY_X509_STRICT
    return context


TLS = tls_context()


def say(message):
    # The coding agent reads the token from stdout, so messages go to stderr.
    print(message, file=sys.stderr)


# --- talking to the identity provider ---------------------------------------

def discover():
    """Ask the IdP where its sign-in page and token endpoint are."""
    url = ISSUER + "/.well-known/openid-configuration"
    with urllib.request.urlopen(url, timeout=30, context=TLS) as response:
        return json.load(response)


def post_token_endpoint(fields):
    """Send a form to the IdP's token endpoint and return its JSON answer."""
    body = urllib.parse.urlencode(fields).encode()
    try:
        with urllib.request.urlopen(discover()["token_endpoint"], body, timeout=30, context=TLS) as response:
            return json.load(response)
    except urllib.error.HTTPError as e:
        raise SystemExit("The IdP refused: " + e.read().decode(errors="replace"))


# --- the saved token ----------------------------------------------------------

# token_store keeps the token in the keychain (macOS), a DPAPI-encrypted file
# (Windows) or the desktop or kernel keyring (Linux).

def save(token):
    token["expires_at"] = int(time.time()) + int(token.get("expires_in", 3600))
    token_store.save(token)
    return token


def load():
    return token_store.load()


def still_valid(token):
    # Treat a token as expired one minute early, so it never runs out mid-request.
    return token and token.get("expires_at", 0) > time.time() + 60


def refresh(token):
    """Get a new token without the browser, using the refresh token."""
    new = post_token_endpoint({
        "grant_type": "refresh_token",
        "client_id": CLIENT_ID,
        "refresh_token": token["refresh_token"],
        "scope": SCOPE,
    })
    # Some IdPs send a new refresh token every time, some only the first time.
    new.setdefault("refresh_token", token["refresh_token"])
    return save(new)


# --- browser sign-in (authorization code with PKCE) ---------------------------

def login():
    # PKCE: a random secret only this script knows. The browser carries only a
    # hash of it, so a stolen sign-in code is useless to anyone else.
    verifier = secrets.token_urlsafe(64)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
    state = secrets.token_urlsafe(16)
    result = {}

    class Callback(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            query = dict(urllib.parse.parse_qsl(urllib.parse.urlparse(self.path).query))
            if urllib.parse.urlparse(self.path).path.rstrip("/") != REDIRECT_PATH.rstrip("/") or not ("code" in query or "error" in query):
                self.send_error(404)  # for example the browser asking for /favicon.ico
                return
            result.update(query)
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.end_headers()
            self.wfile.write(b"<h2>Signed in. You can close this tab and go back to your coding agent.</h2>")

        def log_message(self, *args):
            pass  # keep the terminal quiet

    # Use the first free port from the list. Each one must be registered with
    # the IdP as the redirect URI (AIGW_REDIRECT_URI).
    for port in PORTS:
        try:
            server = http.server.HTTPServer(("127.0.0.1", port), Callback)
            break
        except OSError:
            continue
    else:
        raise SystemExit("Port %s in use. Close the program using it, or set another AIGW_REDIRECT_URI." % ", ".join(map(str, PORTS)))
    redirect_uri = "http://%s:%d%s" % (REDIRECT_HOST, port, REDIRECT_PATH)

    url = discover()["authorization_endpoint"] + "?" + urllib.parse.urlencode({
        "client_id": CLIENT_ID,
        "response_type": "code",
        "scope": SCOPE,
        "redirect_uri": redirect_uri,
        "state": state,
        "code_challenge": challenge,
        "code_challenge_method": "S256",
    })
    say("Opening the browser to sign in. If it does not open, go to:\n  " + url)
    webbrowser.open(url)

    # Wait up to 3 minutes for the browser to come back to the redirect URI.
    deadline = time.time() + 180
    while not result and time.time() < deadline:
        server.timeout = deadline - time.time()
        server.handle_request()
    server.server_close()

    if not result:
        raise SystemExit("Timed out waiting for the sign-in.")
    if "error" in result:
        raise SystemExit("Sign-in failed: %s %s" % (result["error"], result.get("error_description", "")))
    if result.get("state") != state:
        raise SystemExit("Sign-in answer did not match this request; ignored.")

    # Trade the one-time code (plus the PKCE secret) for the token.
    return save(post_token_endpoint({
        "grant_type": "authorization_code",
        "client_id": CLIENT_ID,
        "code": result["code"],
        "redirect_uri": redirect_uri,
        "code_verifier": verifier,
    }))


# --- what Claude Code or Codex calls ---------------------------------------------------

def get_token(may_open_browser):
    token = load()
    if still_valid(token):
        return token["access_token"]
    if token and token.get("refresh_token"):
        try:
            return refresh(token)["access_token"]
        except SystemExit as e:
            say(str(e))  # refresh token expired or revoked: sign in again
    if not may_open_browser:
        raise SystemExit("Not signed in. Run in a terminal:  python3 %s%s login" % (sys.argv[0], CONFIG_ARG))
    return login()["access_token"]


def main():
    command = sys.argv[1] if len(sys.argv) > 1 else "token"
    if command != "logout" and not (ISSUER and CLIENT_ID):
        raise SystemExit("Set AIGW_ISSUER and AIGW_CLIENT_ID, as environment variables or in a --config file.")

    if command == "login":
        login()
        say("Signed in.")
    elif command == "token":
        # apiKeyHelper: Claude Code sends this as the gateway credential.
        sys.stdout.write(get_token(may_open_browser=True))
    elif command == "header":
        # customHeadersHelper: Claude Code adds this header and keeps the
        # user's Anthropic subscription login in its own header. Claude Code
        # stops the command after 30 seconds, too short for a browser sign-in,
        # so this only renews; the user runs "login" once beforehand.
        print(json.dumps({"x-portkey-api-key": get_token(may_open_browser=False)}))
    elif command == "logout":
        token_store.delete()
        say("Signed out.")
    else:
        raise SystemExit(__doc__)


if __name__ == "__main__":
    main()
