#!/usr/bin/env python3
"""
Device sign-in for Claude Code or Codex through the Prisma AIRS AI Gateway.

For use over SSH, in a container or on any machine without a browser.
It works like signing a TV in to a streaming service: this script shows an
address and a short code, and the user enters the code in a browser on any
device - their laptop or phone.

Commands
  python3 device_sign_in.py login    sign in now (shows the address and code)
  python3 device_sign_in.py token    print the token (Claude Code apiKeyHelper,
                                     Codex auth or credential_export)
  python3 device_sign_in.py header   print {"x-portkey-api-key": token}
                                     (for customHeadersHelper)
  python3 device_sign_in.py logout   delete the saved token

Run "login" in a terminal first. The coding agent runs the helper in the
background, so the user would never see the code; "token" and "header" only
renew a token you already have.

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

Not every IdP offers device sign-in: see the LIVE article for which do and
which app setting turns it on.

The token is kept in the keychain on macOS, a DPAPI-encrypted file on
Windows, and on Linux the desktop or kernel keyring (Linux needs an extra
tool: see token_store.py). token_store.py must be in the same folder.

Python 3.8 or later, standard library only: nothing to install.
"""

import json
import os
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

import token_store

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
    """Ask the IdP where its endpoints are."""
    url = ISSUER + "/.well-known/openid-configuration"
    with urllib.request.urlopen(url, timeout=30, context=TLS) as response:
        return json.load(response)


def post(url, fields):
    """Send a form to the IdP. Returns (answer, None) or (None, error answer)."""
    body = urllib.parse.urlencode(fields).encode()
    try:
        with urllib.request.urlopen(url, body, timeout=30, context=TLS) as response:
            return json.load(response), None
    except urllib.error.HTTPError as e:
        text = e.read().decode(errors="replace")
        try:
            return None, json.loads(text)
        except ValueError:
            return None, {"error": "http_%d" % e.code, "error_description": text[:300]}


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
    """Get a new token without signing in again, using the refresh token."""
    new, error = post(discover()["token_endpoint"], {
        "grant_type": "refresh_token",
        "client_id": CLIENT_ID,
        "refresh_token": token["refresh_token"],
        "scope": SCOPE,
    })
    if error:
        return None
    # Some IdPs send a new refresh token every time, some only the first time.
    new.setdefault("refresh_token", token["refresh_token"])
    return save(new)


# --- device sign-in (RFC 8628) ------------------------------------------------

def login():
    endpoints = discover()
    if "device_authorization_endpoint" not in endpoints:
        raise SystemExit("This IdP does not offer device sign-in. Use browser_sign_in.py instead.")

    # 1. Ask the IdP for a code.
    start, error = post(endpoints["device_authorization_endpoint"], {"client_id": CLIENT_ID, "scope": SCOPE})
    if error:
        raise SystemExit("The IdP refused: %s %s" % (error.get("error"), error.get("error_description", "")))

    # 2. Show it. verification_uri_complete has the code built in, so it is the
    #    address to put in a QR code if you add one.
    say("\nOn any device, open:  %s" % start["verification_uri"])
    say("and enter the code:   %s" % start["user_code"])
    if start.get("verification_uri_complete"):
        say("(or open %s)" % start["verification_uri_complete"])
    say("\nWaiting for you to sign in...")

    # 3. Ask the IdP every few seconds whether the user has finished.
    interval = int(start.get("interval", 5))
    deadline = time.time() + int(start.get("expires_in", 600))
    while time.time() < deadline:
        time.sleep(interval)
        token, error = post(endpoints["token_endpoint"], {
            "grant_type": "urn:ietf:params:oauth:grant-type:device_code",
            "client_id": CLIENT_ID,
            "device_code": start["device_code"],
        })
        if token:
            return save(token)
        if error.get("error") == "authorization_pending":
            continue  # not finished yet
        if error.get("error") == "slow_down":
            interval += 5  # the IdP asks us to ask less often
            continue
        raise SystemExit("Sign-in failed: %s %s" % (error.get("error"), error.get("error_description", "")))
    raise SystemExit("The code expired. Run login again.")


# --- what Claude Code or Codex calls ---------------------------------------------------

def get_token():
    token = load()
    if still_valid(token):
        return token["access_token"]
    if token and token.get("refresh_token"):
        new = refresh(token)
        if new:
            return new["access_token"]
    raise SystemExit("Not signed in. Run in a terminal:  python3 %s%s login" % (sys.argv[0], CONFIG_ARG))


def main():
    command = sys.argv[1] if len(sys.argv) > 1 else "token"
    if command != "logout" and not (ISSUER and CLIENT_ID):
        raise SystemExit("Set AIGW_ISSUER and AIGW_CLIENT_ID, as environment variables or in a --config file.")

    if command == "login":
        login()
        say("Signed in.")
    elif command == "token":
        # apiKeyHelper: Claude Code sends this as the gateway credential.
        sys.stdout.write(get_token())
    elif command == "header":
        # customHeadersHelper: Claude Code adds this header and keeps the
        # user's Anthropic subscription login in its own header.
        print(json.dumps({"x-portkey-api-key": get_token()}))
    elif command == "logout":
        token_store.delete()
        say("Signed out.")
    else:
        raise SystemExit(__doc__)


if __name__ == "__main__":
    main()
