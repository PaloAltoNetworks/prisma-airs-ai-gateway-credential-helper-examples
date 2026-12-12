# Credential helper examples for Prisma AIRS AI Gateway (Claude Code and Codex)

The software and templates in this repository are provided as is, with best-effort support only. See [SUPPORT.md](SUPPORT.md).

Claude Code and Codex can both sign users in to Prisma AIRS AI Gateway with their company identity provider (IdP) on
their own. Set that up first, with the LIVE article for your coding agent:

- **Claude Code:** [Claude Code: Idira, Microsoft Entra ID, Okta or PingOne sign-in with Prisma AIRS AI Gateway](https://live.paloaltonetworks.com/t5/community-blogs/claude-code-idira-microsoft-entra-id-okta-or-pingone-sign-in/ba-p/1432851)
- **Codex:** [Codex: Idira, Microsoft Entra ID, Okta or PingOne sign-in with Prisma AIRS AI Gateway](https://live.paloaltonetworks.com/t5/community-blogs/codex-idira-microsoft-entra-id-okta-or-pingone-sign-in-with/ba-p/1434146)

The helpers in this repository are **examples for the scenarios that Claude Code and Codex don't support natively**.
Each article lists them:
[What Claude Code's sign-in does not cover](https://live.paloaltonetworks.com/t5/community-blogs/claude-code-idira-microsoft-entra-id-okta-or-pingone-sign-in/ba-p/1432851#what-the-sign-in-does-not-cover)
and
[What this article does not cover (Codex)](https://live.paloaltonetworks.com/t5/community-blogs/codex-idira-microsoft-entra-id-okta-or-pingone-sign-in-with/ba-p/1434146#what-this-article-does-not-cover).

| Coding agent | Scenario the helper covers | Setting that runs the helper |
|---|---|---|
| Claude Code | Users with an **Anthropic subscription** (Claude Team or Enterprise seat) routed through the gateway | `customHeadersHelper` |
| Claude Code | Computers you **can't configure machine-wide** (no MDM or administrator rights), for example a pilot or contractors' laptops | `apiKeyHelper` |
| Claude Code | **Device sign-in** with a short code, for SSH, containers and remote machines | `apiKeyHelper` or `customHeadersHelper` |
| Codex | **Linux machines without a desktop keyring**, such as servers and containers, where Codex's own gateway sign-in can't save the token | `[model_providers.<id>.auth]` |

The IdP app and the gateway are set up as in the articles. The helper only replaces the sign-in on the user's computer.
Don't configure both on the same computer: Claude Code's own gateway sign-in replaces a credential helper, and in
Codex the `auth` table replaces `gateway_oauth`.

## What's here

| Folder | What it is |
|---|---|
| [`python/`](python/) | Two short, readable scripts, `browser_sign_in.py` and `device_sign_in.py`, plus `token_store.py`, which keeps the token encrypted. Python 3.8+, nothing to install. Start here to see how it works. |
| [`advanced/`](advanced/) | A compiled helper in Go: one file, no dependencies on the user's computer. Adds background renewal, a lock so several coding agent windows don't sign in at once, and both sign-in methods in one program. |

Both run on macOS, Windows and Linux, and work with Claude Code and Codex.

## How the tokens are protected

On macOS and Windows, neither example saves the token as plain text. If it can't be encrypted, it isn't saved.

> [!WARNING]
> **Linux:** Linux has no built-in keychain like macOS and Windows, so the token isn't always encrypted there.
> See the Linux column below.

| | macOS | Windows | Linux |
|---|---|---|---|
| **Python** | The user's login keychain, encrypted with their login password. Python created the item, so any Python program the user runs can read it without a prompt. | A file encrypted with DPAPI, the encryption Windows ties to the user's login: `%LOCALAPPDATA%\aigw-example\token.bin`. Only that user, on that computer, can decrypt it. | Needs one of two tools the user installs (see the quick start). The desktop keyring (`secret-tool`), encrypted with the user's login password, works in a desktop session only. The kernel keyring (`keyctl`), for servers over SSH, keeps the token in memory and never on disk, so it's gone after a restart or 3 days unused. Without either tool, the script stops and says what to install. It never saves the token as plain text. Most containers block the kernel keyring, so there the script can't save the token. |
| **Go** | The user's login keychain. Only the helper itself can read it without a prompt. | A DPAPI-encrypted file, as for Python: `%LOCALAPPDATA%\aigw-auth\token.json`. | The kernel keyring, with nothing to install. Where it's blocked, as in most containers, the helper saves the token **not encrypted**, in `~/.config/aigw-auth/token.json`, readable only by the user. It then prints a warning in capital letters after `login` and in `status`. |

Claude Code and Codex run the helper in the background and don't show its messages, so users see that warning in the
terminal where they sign in, not in the coding agent.

## Settings

Both helpers read the same settings. Only `AIGW_ISSUER` and `AIGW_CLIENT_ID` are required:

| Setting | What it is |
|---|---|
| `AIGW_ISSUER` | Issuer URL of your IdP, as in the article |
| `AIGW_CLIENT_ID` | Client ID of the app you created in the IdP |
| `AIGW_SCOPE` | Scopes to request: the ones the article uses for your IdP (see below) |
| `AIGW_REDIRECT_URI` | The redirect URI registered in the IdP app, copied from step 2b of the article. See [Redirect URI](#redirect-uri) |
| `AIGW_CA_FILE` | Optional. A PEM certificate to trust as well as the system's, for example your company's TLS-inspection certificate. The Python helper then also turns off Python's strict certificate checks (on by default since Python 3.13), which reject the certificates many inspection proxies create for each site. |

The settings come from one of two places:

- **Environment variables.** Claude Code passes the `env` block of its `settings.json` to the helper.
- **A settings file**, given with `--config FILE`: one `NAME=value` per line, lines starting with `#` are skipped. Use
  it with Codex, which can't pass environment variables to a helper. Values in the file replace environment
  variables. For example `~/.codex/aigw.conf`:

  ```
  AIGW_ISSUER=https://example-org.okta.com/oauth2/default
  AIGW_CLIENT_ID=0oaexample1234567890
  AIGW_SCOPE=openid profile offline_access
  AIGW_REDIRECT_URI=http://127.0.0.1:43127/callback
  ```

**Scopes by IdP**, as in the articles:

| IdP | `AIGW_SCOPE` |
|---|---|
| Idira | `openid profile completions.write` |
| Microsoft Entra ID | `openid profile offline_access api://<client ID>/completions.write` |
| Okta | `openid profile offline_access` |
| PingOne | `openid profile completions.write` |

### Redirect URI

Browser sign-in sends the user back to an address on their own computer, the redirect URI. It must exactly match one
registered in the IdP app. **Set `AIGW_REDIRECT_URI` to the redirect URI you registered in step 2b of the article**,
and the app needs no change:

| Article | `AIGW_REDIRECT_URI` (example from the article) | Step 2b, where you registered it |
|---|---|---|
| [Claude Code](https://live.paloaltonetworks.com/t5/community-blogs/claude-code-idira-microsoft-entra-id-okta-or-pingone-sign-in/ba-p/1432851#step-2) | `http://127.0.0.1:53180/gateway-sign-in/callback` | [Idira](https://live.paloaltonetworks.com/t5/community-blogs/claude-code-idira-microsoft-entra-id-okta-or-pingone-sign-in/ba-p/1432851#idira-step-2b), [Entra ID](https://live.paloaltonetworks.com/t5/community-blogs/claude-code-idira-microsoft-entra-id-okta-or-pingone-sign-in/ba-p/1432851#entra-step-2b), [Okta](https://live.paloaltonetworks.com/t5/community-blogs/claude-code-idira-microsoft-entra-id-okta-or-pingone-sign-in/ba-p/1432851#okta-step-2b), [PingOne](https://live.paloaltonetworks.com/t5/community-blogs/claude-code-idira-microsoft-entra-id-okta-or-pingone-sign-in/ba-p/1432851#pingone-step-2b) |
| [Codex](https://live.paloaltonetworks.com/t5/community-blogs/codex-idira-microsoft-entra-id-okta-or-pingone-sign-in-with/ba-p/1434146#step-2) | `http://127.0.0.1:43127/callback` | [Idira](https://live.paloaltonetworks.com/t5/community-blogs/codex-idira-microsoft-entra-id-okta-or-pingone-sign-in-with/ba-p/1434146#idira-step-2b), [Entra ID](https://live.paloaltonetworks.com/t5/community-blogs/codex-idira-microsoft-entra-id-okta-or-pingone-sign-in-with/ba-p/1434146#entra-step-2b), [Okta](https://live.paloaltonetworks.com/t5/community-blogs/codex-idira-microsoft-entra-id-okta-or-pingone-sign-in-with/ba-p/1434146#okta-step-2b), [PingOne](https://live.paloaltonetworks.com/t5/community-blogs/codex-idira-microsoft-entra-id-okta-or-pingone-sign-in-with/ba-p/1434146#pingone-step-2b) |

- **Microsoft Entra ID** accepts any port for `127.0.0.1`, so the article registers the address without one. Leave the
  port out here too, for example `http://127.0.0.1/gateway-sign-in/callback`: the helper picks a free port.
- **Use your own port** if the article's value differs: copy the exact address from your IdP app.
- **The helper can't sign in while the coding agent's own sign-in uses the same port.** That only matters for the
  minute a sign-in takes.
- **Without `AIGW_REDIRECT_URI`**, the helper uses `http://127.0.0.1:8126/callback` (or `8127`, `8128` if the port is
  in use). Register those three addresses in the IdP app.

**Device sign-in** has to be turned on in the IdP app: see the device steps in the articles (Idira
does not offer it).

## Quick start (Python)

1. Set up the IdP app and the gateway as the article describes. Note the redirect URI from step 2b: it goes into
   `AIGW_REDIRECT_URI` (see [Redirect URI](#redirect-uri)).
2. Copy `python/browser_sign_in.py` (or `device_sign_in.py`) and `python/token_store.py` to the user's computer,
   into the same folder, for example `~/aigw/`.

   **Linux only:** install a tool for the script to keep the token in. The script won't save the token as plain text.

   | Where the coding agent runs | Ubuntu, Debian | Fedora, RHEL |
   |---|---|---|
   | Desktop session | `sudo apt install libsecret-tools` | `sudo dnf install libsecret` |
   | Server over SSH | `sudo apt install keyutils` | `sudo dnf install keyutils` |
3. Put the settings in a file, for example `~/aigw/aigw.conf` (see [Settings](#settings)), and sign in once from a
   terminal, to check them:

   ```bash
   python3 ~/aigw/browser_sign_in.py --config ~/aigw/aigw.conf login
   ```

   With device sign-in, run `device_sign_in.py` instead: it shows an address and a short code to enter in a browser on
   any device.
4. Set up your coding agent: [Claude Code](#use-with-claude-code) or [Codex](#use-with-codex).

On Windows, use `python` instead of `python3`.

## Use with Claude Code

Add one of these to `~/.claude/settings.json`, with your own values. Merge it with what is already in the file. The
settings can be in the `env` block, as here, or in a `--config` file, as for Codex.

**`apiKeyHelper`** (the gateway holds the model provider's credentials: Amazon Bedrock, Google Vertex AI, Microsoft
Foundry or an Anthropic API key):

```json
{
  "apiKeyHelper": "python3 ~/aigw/browser_sign_in.py token",
  "env": {
    "ANTHROPIC_BASE_URL": "https://example.gateway.address",
    "CLAUDE_CODE_API_KEY_HELPER_TTL_MS": "300000",
    "AIGW_ISSUER": "https://example-org.okta.com/oauth2/default",
    "AIGW_CLIENT_ID": "0oaexample1234567890",
    "AIGW_SCOPE": "openid profile offline_access",
    "AIGW_REDIRECT_URI": "http://127.0.0.1:53180/gateway-sign-in/callback"
  }
}
```

**`customHeadersHelper`** (Anthropic subscription, Claude Code 2.1.341 or later). The helper sends the IdP token in its
own header, `x-portkey-api-key`, and Claude Code keeps sending the Anthropic login in `Authorization`. The gateway
configuration has to forward `authorization` and `anthropic-beta` to Anthropic: see the article.

```json
{
  "customHeadersHelper": "python3 ~/aigw/browser_sign_in.py header",
  "env": {
    "ANTHROPIC_BASE_URL": "https://example.gateway.address",
    "AIGW_ISSUER": "https://example-org.okta.com/oauth2/default",
    "AIGW_CLIENT_ID": "0oaexample1234567890",
    "AIGW_SCOPE": "openid profile offline_access",
    "AIGW_REDIRECT_URI": "http://127.0.0.1:53180/gateway-sign-in/callback"
  }
}
```

Start `claude` and send a message. With `customHeadersHelper`, run `/login` first and sign in with your Anthropic
account. These computers must not also get the article's sign-in settings (`inferenceIdpOidc`), `ANTHROPIC_API_KEY`
or `ANTHROPIC_AUTH_TOKEN`.

On Windows, use a full path such as `C:\\Users\\me\\aigw\\browser_sign_in.py` (each backslash doubled inside JSON).

## Use with Codex

Add the helper to your model provider in `~/.codex/config.toml`, in place of the `gateway_oauth` section from the
article. The provider name and gateway address are the ones from the article:

```toml
[model_providers.airs-ai-gateway]
name = "AIRS AI Gateway"
base_url = "https://example.gateway.address/v1"
wire_api = "responses"

[model_providers.airs-ai-gateway.auth]
command = "python3"
args = ["/home/me/aigw/browser_sign_in.py", "--config", "/home/me/aigw/aigw.conf", "token"]
timeout_ms = 300000
refresh_interval_ms = 300000
```

- **The settings file** includes `AIGW_REDIRECT_URI` with Codex's redirect URI from step 2b of the article, for
  example `http://127.0.0.1:43127/callback` (see [Redirect URI](#redirect-uri)).
- **`command` and `args`:** use full paths, as Codex's documentation asks. With the Go helper:
  `command = "/home/me/aigw/aigw-auth"` and `args = ["--config", "/home/me/aigw/aigw.conf", "token"]`.
- **`timeout_ms`:** how long Codex waits for the helper, in milliseconds. The default, `30000` (30 seconds), is too
  short when the helper has to open the browser for a sign-in, which can take minutes. `300000` gives it 5 minutes.
  Put the line in the `[model_providers.<id>.auth]` section, as above. With device sign-in, or over SSH, Codex can't
  show the sign-in, so run `login` in a terminal first; `token` then only renews.
- **`refresh_interval_ms`:** how often Codex asks the helper for a fresh token, in milliseconds. The helper answers
  from its saved token and renews it with the IdP when it's about to expire.

Start `codex` and send a message.

On Windows, use single quotes, which keep backslashes as they are:
`command = 'C:\Users\me\aigw\aigw-auth.exe'` and `args = ["--config", 'C:\Users\me\aigw\aigw.conf', "token"]`.

## When users have to sign in again

The helper renews the token silently with the IdP's refresh token. When that runs out, `token` opens the browser again
(browser sign-in only). `header` mode and device sign-in can't show anything to the user from inside the coding agent,
so the user runs `login` again in a terminal.

## Advanced helper (Go)

Build it with [Go](https://go.dev/dl/) 1.23 or later. The compiled helper has no external dependencies, such as a
specific Python version, on the user's computer:

```bash
cd advanced
go build -o aigw-auth .                                         # this computer
GOOS=darwin  GOARCH=arm64 go build -o dist/aigw-auth-mac-arm64 .
GOOS=darwin  GOARCH=amd64 go build -o dist/aigw-auth-mac-intel .
GOOS=windows GOARCH=amd64 go build -o dist/aigw-auth.exe .
GOOS=linux   GOARCH=amd64 go build -o dist/aigw-auth-linux .
GOOS=linux   GOARCH=arm64 go build -o dist/aigw-auth-linux-arm64 .
```

Use it like the Python scripts, with the same settings, as environment variables or with `--config FILE`:

| Command | What it does |
|---|---|
| `aigw-auth login` | Browser sign-in |
| `aigw-auth login --device` | Device sign-in |
| `aigw-auth token` | Prints the token, for Claude Code's `apiKeyHelper` and Codex's `auth` command. Opens the browser if needed, or tells SSH users to run `login --device`. |
| `aigw-auth header` | Prints `{"x-portkey-api-key": "<token>"}`, for Claude Code's `customHeadersHelper` |
| `aigw-auth status` / `whoami` / `logout` | Shows the saved token, shows who is signed in, deletes the token |

All settings are listed at the top of [`advanced/main.go`](advanced/main.go). The binaries are not code-signed. Sign
them with your organisation's certificate before you distribute them: unsigned programs trigger warnings on macOS
and Windows, and on macOS each rebuild has to be allowed to read its keychain item again.

## Troubleshooting

| Symptom | Fix |
|---|---|
| Claude Code: `Not signed in` in `/status` | Run the helper's `login` command in a terminal. |
| Claude Code: `x-api-key missing or invalid` from Anthropic | You use an Anthropic subscription with `apiKeyHelper`. Switch to `customHeadersHelper`. |
| Codex: the request fails right after it starts, before a sign-in finishes | `timeout_ms` is too short, or Codex can't show the sign-in (SSH, device sign-in). Raise `timeout_ms` or run `login` in a terminal first ([Use with Codex](#use-with-codex)). |
| `AIGW_ISSUER and AIGW_CLIENT_ID not set` | The helper found no settings. For Codex, check the `--config` path in `args`: it has to be a full path. |
| `401` from the gateway | Decode the token (for example at a JWT decoder you trust) and compare its claims and issuer with the article. |
| `403` from a hybrid gateway, `User is not a member of the resolved workspace` | See the `JWT_JIT_USER_ACCESS` note in step 3a of the article. |
| `Not signed in` over SSH to a Mac, right after signing in | The keychain is locked in SSH sessions. Run `security unlock-keychain` first. |
| Python on Linux: `Neither secret-tool nor keyctl is installed` | Install one, as in quick start step 2. |
| Python on Linux: `the kernel keyring is blocked here` | You're in a container. Run the coding agent outside the container, or use the Go helper, which saves the token unencrypted there and warns you. |
| Python 3.13 or later: `CERTIFICATE_VERIFY_FAILED`, `Missing Authority Key Identifier` | A TLS-inspecting proxy re-signs the IdP's certificate in a way Python 3.13 rejects. Set `AIGW_CA_FILE` to your company's TLS-inspection certificate (see [Settings](#settings)). |
| Device sign-in: `unauthorized_client`, `AADSTS7000218` | Device sign-in is not turned on in the IdP app. See the device steps in the article. |
