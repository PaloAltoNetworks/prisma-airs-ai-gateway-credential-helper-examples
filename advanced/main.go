// aigw-auth - OAuth sign-in for an AI gateway, as a credential helper for
// Claude Code (apiKeyHelper, customHeadersHelper) or Codex (auth command,
// gateway_oauth.credential_export).
//
//	aigw-auth token     print a valid access token, obtaining one if needed
//	                    (apiKeyHelper)
//	aigw-auth header    print {"x-portkey-api-key": "<token>"}
//	                    (customHeadersHelper: keeps an Anthropic
//	                    subscription login in Authorization)
//	aigw-auth login     browser sign-in (authorization code + PKCE)
//	aigw-auth login --device
//	                    device sign-in, for SSH and machines without a browser
//	aigw-auth status    show cached token state
//	aigw-auth whoami    identity inside the cached token
//	aigw-auth logout    delete the cached token (--all: every profile's)
//
// `token` is what apiKeyHelper calls: it prints the credential and nothing
// else. It stops at the first rung that works:
//
//  1. cached token still valid       instant
//  2. refresh grant                  ~1s, no browser
//  3. browser sign-in                one tab; closes itself if SSO is live
//
// One compiled program for macOS and Windows: nothing has to be installed for
// it to run, so nothing can be uninstalled from under it.
//
// It knows nothing about any particular gateway or identity provider. All of
// that arrives in environment variables, set in the "env" block of Claude
// Code's settings.json (Claude Code passes them to the helper), or in a file
// given with --config FILE, one NAME=value per line, for Codex, which cannot
// pass environment variables to a helper. Values in the file replace
// environment variables:
//
//	AIGW_ISSUER          OIDC issuer URL                          (required)
//	AIGW_CLIENT_ID       OAuth client ID                          (required)
//	AIGW_SCOPE           scopes to request        default "openid profile"
//	                     (many IdPs issue refresh tokens only with offline_access)
//	AIGW_AUDIENCE        optional `audience` parameter for the sign-in request;
//	                     Auth0, for one, issues a JWT access token only with it
//	AIGW_REDIRECT_URI    the redirect URI registered in the IdP app, e.g.
//	                     http://127.0.0.1:53180/gateway-sign-in/callback
//	                     (Claude Code's format) or http://127.0.0.1:43127/callback
//	                     (Codex's format). Without a port, any free port is
//	                     used (Microsoft Entra ID accepts that).
//	                     default http://127.0.0.1:8126/callback (or 8127, 8128)
//	AIGW_HEADER          header name for `header`  default "x-portkey-api-key"
//	AIGW_PROFILE         keeps several configurations' tokens apart
//	AIGW_PAGE_TITLE      product name on the sign-in page  default "AI Gateway"
//	AIGW_BRAND_DIR       optional logo.svg + brand.css for the sign-in page
//	                     default: <config dir>/brand
//	AIGW_NO_BROWSER=1    never open a browser; fail instead
//	AIGW_LOGIN_TIMEOUT   seconds to wait for a browser sign-in  default 180
//	AIGW_SILENT_TIMEOUT  seconds for a background renewal       default 45
//	AIGW_RENEW_AHEAD     renew in the background with this many seconds left
//	                     default 300; 0 disables
//	AIGW_TOKEN_ENDPOINT  override the token endpoint discovery advertises
//	AIGW_CA_FILE         optional PEM certificate to trust as well, such as
//	                     your company's TLS-inspection certificate
//	AIGW_CLIENT_SECRET   confidential clients only; never ship one
//	AIGW_NO_DISCO_CACHE  refetch the discovery document every time
//	AIGW_CONFIG_DIR      where the token file and lock are kept (tests)
package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

var version = "dev" // set by the build

type config struct {
	Issuer, ClientID, Scope, Audience, Secret, TokenEndpoint string
	Ports                                                    []int
	RedirectHost, RedirectPath                               string
	Dir, Cache, Disco, RenewMark, LockFile                   string
	Title, BrandDir, Store                                   string
	LoginTimeout, SilentTimeout, RenewAhead                  time.Duration
	NoBrowser, NoDiscoCache                                  bool
	BaseURL, Header                                          string
}

func env(name, def string) string {
	if v := os.Getenv(name); v != "" {
		return v
	}
	return def
}

func envSeconds(name string, def int) time.Duration {
	n, err := strconv.Atoi(env(name, strconv.Itoa(def)))
	if err != nil || n < 0 {
		n = def
	}
	return time.Duration(n) * time.Second
}

func loadConfig() (*config, error) {
	c := &config{
		Issuer:        strings.TrimRight(os.Getenv("AIGW_ISSUER"), "/"),
		ClientID:      os.Getenv("AIGW_CLIENT_ID"),
		Scope:         env("AIGW_SCOPE", "openid profile"),
		Audience:      os.Getenv("AIGW_AUDIENCE"),
		Secret:        os.Getenv("AIGW_CLIENT_SECRET"),
		TokenEndpoint: os.Getenv("AIGW_TOKEN_ENDPOINT"),
		Title:         env("AIGW_PAGE_TITLE", "AI Gateway"),
		LoginTimeout:  envSeconds("AIGW_LOGIN_TIMEOUT", 180),
		SilentTimeout: envSeconds("AIGW_SILENT_TIMEOUT", 45),
		RenewAhead:    envSeconds("AIGW_RENEW_AHEAD", 300),
		NoBrowser:     env("AIGW_NO_BROWSER", "0") != "0",
		NoDiscoCache:  os.Getenv("AIGW_NO_DISCO_CACHE") != "",
		BaseURL:       os.Getenv("ANTHROPIC_BASE_URL"),
		Header:        env("AIGW_HEADER", "x-portkey-api-key"),
	}
	if err := c.redirectSettings(os.Getenv("AIGW_REDIRECT_URI")); err != nil {
		return nil, err
	}
	if f := os.Getenv("AIGW_CA_FILE"); f != "" {
		if err := trustCAFile(f); err != nil {
			return nil, err
		}
	}
	c.Dir = env("AIGW_CONFIG_DIR", defaultDir())
	suffix := ""
	if p := os.Getenv("AIGW_PROFILE"); p != "" {
		suffix = "." + p
	}
	c.Cache = filepath.Join(c.Dir, "token"+suffix+".json")
	c.Disco = filepath.Join(c.Dir, "discovery"+suffix+".json")
	c.RenewMark = c.Cache + ".renew"
	c.LockFile = c.Cache + ".lock"
	c.BrandDir = env("AIGW_BRAND_DIR", filepath.Join(c.Dir, "brand"))
	// macOS: the keychain. Windows: a DPAPI-encrypted file. Linux: the kernel
	// keyring, or an unencrypted file where that is blocked. See token.go.
	c.Store = "file"
	if secureStoreName() != "" {
		c.Store = "keychain"
	}
	return c, nil
}

// redirectSettings sets the host, the ports to try and the path of the redirect
// URI from AIGW_REDIRECT_URI, or the default http://127.0.0.1:8126-8128/callback.
func (c *config) redirectSettings(uri string) error {
	c.RedirectHost, c.Ports, c.RedirectPath = "127.0.0.1", []int{8126, 8127, 8128}, "/callback"
	if uri == "" {
		return nil
	}
	u, err := url.Parse(uri)
	if err != nil || u.Scheme != "http" || (u.Hostname() != "127.0.0.1" && u.Hostname() != "localhost") {
		return fmt.Errorf("AIGW_REDIRECT_URI must start with http://127.0.0.1 or http://localhost")
	}
	c.RedirectHost, c.RedirectPath = u.Hostname(), u.Path // exactly as registered
	if c.RedirectPath == "" {
		c.RedirectPath = "/"
	}
	if u.Port() != "" {
		n, err := strconv.Atoi(u.Port())
		if err != nil || n < 1 || n > 65535 {
			return fmt.Errorf("AIGW_REDIRECT_URI: %q is not a port number", u.Port())
		}
		c.Ports = []int{n}
	}
	return nil
}

// The identity provider settings are only needed to talk to it. status,
// whoami and logout work from the cache alone, so they do not insist.
func (c *config) needIdP() error {
	var missing []string
	if c.Issuer == "" {
		missing = append(missing, "AIGW_ISSUER")
	}
	if c.ClientID == "" {
		missing = append(missing, "AIGW_CLIENT_ID")
	}
	if len(missing) > 0 {
		return fmt.Errorf("%s not set - set it in the env block of Claude Code's settings.json, or in a --config file", strings.Join(missing, " and "))
	}
	return nil
}

func say(format string, a ...any) { fmt.Fprintf(os.Stderr, format+"\n", a...) }

func fail(err error) {
	say("aigw-auth: %v", err)
	os.Exit(1)
}

func argValue(args []string, name string) (string, bool) {
	for i, a := range args {
		if a == name && i+1 < len(args) {
			return args[i+1], true
		}
		if strings.HasPrefix(a, name+"=") {
			return a[len(name)+1:], true
		}
	}
	return "", false
}

func hasArg(args []string, name string) bool {
	for _, a := range args {
		if a == name {
			return true
		}
	}
	return false
}

const usage = `usage: aigw-auth [--config FILE] token | header | login [--device] | status | whoami | logout | version
configuration comes from AIGW_* environment variables or a --config file; see the source header`

// helperCmd is how messages tell the user to run the helper: with --config
// when the settings came from a file.
var helperCmd, configPath = "aigw-auth", ""

// applyConfigFile removes "--config FILE" from args and sets every NAME=value
// line of FILE as an environment variable. Lines starting with # are skipped.
func applyConfigFile(args []string) ([]string, error) {
	for i, a := range args {
		path, ok := "", false
		n := 1
		if a == "--config" && i+1 < len(args) {
			path, ok, n = args[i+1], true, 2
		} else if strings.HasPrefix(a, "--config=") {
			path, ok = a[len("--config="):], true
		} else if a == "--config" {
			return nil, errors.New("--config needs a file name")
		}
		if !ok {
			continue
		}
		if strings.HasPrefix(path, "~/") {
			if home, err := os.UserHomeDir(); err == nil {
				path = filepath.Join(home, path[2:])
			}
		}
		configPath = path
		data, err := os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("cannot read the --config file: %v", err)
		}
		for _, line := range strings.Split(string(data), "\n") {
			line = strings.TrimSpace(line)
			if line == "" || strings.HasPrefix(line, "#") || !strings.Contains(line, "=") {
				continue
			}
			kv := strings.SplitN(line, "=", 2)
			os.Setenv(strings.TrimSpace(kv[0]), strings.Trim(strings.TrimSpace(kv[1]), `"`))
		}
		return append(append([]string{}, args[:i]...), args[i+n:]...), nil
	}
	return args, nil
}

func main() {
	all, err := applyConfigFile(os.Args[1:])
	if err != nil {
		fail(err)
	}
	if len(all) < len(os.Args)-1 {
		helperCmd = "aigw-auth --config " + configPath
	}
	cmd := "token"
	var args []string
	if len(all) > 0 {
		cmd, args = all[0], all[1:]
	}
	c, err := loadConfig()
	if err != nil {
		fail(err)
	}
	switch cmd {
	case "token":
		tok, err := c.token(true)
		if err != nil {
			fail(err)
		}
		os.Stdout.WriteString(tok.AccessToken) // no newline - helper contract
	case "header":
		// Claude Code gives customHeadersHelper 30 seconds, too short for a
		// sign-in, so this never waits for one: see headerToken.
		tok, err := c.token(false)
		if err != nil {
			fail(err)
		}
		out, _ := json.Marshal(map[string]string{c.Header: tok.AccessToken})
		os.Stdout.Write(out)
	case "login":
		if err := c.needIdP(); err != nil {
			fail(err)
		}
		timeout := time.Duration(0)
		if v, ok := argValue(args, "--timeout"); ok {
			n, _ := strconv.Atoi(v)
			timeout = time.Duration(n) * time.Second
		}
		var tok *token
		if hasArg(args, "--device") {
			tok, err = c.deviceLogin()
		} else {
			tok, err = c.login(hasArg(args, "--silent"), timeout)
		}
		if err != nil {
			fail(err)
		}
		say("Signed in. Token valid %ds.", tok.ExpiresIn)
		c.warnIfPlaintext()
	case "_prerenew":
		c.prerenew()
	case "status":
		need := 0
		if v, ok := argValue(args, "--min-remaining"); ok {
			if need, err = strconv.Atoi(v); err != nil {
				fail(errors.New("--min-remaining needs a number"))
			}
		}
		tok := c.load()
		if tok == nil {
			fail(errors.New("no cached token"))
		}
		left := int(tok.ExpiresAt - time.Now().Unix())
		state := "valid"
		if left <= 0 {
			state = "EXPIRED"
		}
		rt := "no"
		if tok.RefreshToken != "" {
			rt = "yes"
		}
		msg := fmt.Sprintf("%s, %ds remaining, refresh_token=%s", state, left, rt)
		if left < need {
			say("%s", msg)
			os.Exit(1)
		}
		fmt.Println(msg)
		c.warnIfPlaintext()
	case "whoami":
		cl := claimsOf(c.load())
		if cl == nil {
			fail(errors.New("no decodable token"))
		}
		who := first(cl.str("email_id"), cl.str("email"), cl.str("preferred_username"), cl.str("sub"))
		if who == "" {
			fail(errors.New("no identity claim in token"))
		}
		fmt.Println(who)
	case "logout":
		if err := c.forget(hasArg(args, "--all")); err != nil {
			fail(err)
		}
		say("logged out")
	case "version", "--version":
		fmt.Println("aigw-auth " + version)
	default:
		say("%s", usage)
		os.Exit(2)
	}
}
