package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

type authError struct {
	msg, code string // code: the IdP's `error`, or "timeout"
}

func (e *authError) Error() string { return e.msg }

var client = &http.Client{Timeout: 30 * time.Second}

// trustCAFile makes client trust the certificates in a PEM file as well as
// the system's, for example a company's TLS-inspection certificate.
func trustCAFile(path string) error {
	pem, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("AIGW_CA_FILE: %v", err)
	}
	pool, err := x509.SystemCertPool()
	if err != nil || pool == nil {
		pool = x509.NewCertPool()
	}
	if !pool.AppendCertsFromPEM(pem) {
		return fmt.Errorf("AIGW_CA_FILE: no PEM certificate in %s", path)
	}
	client.Transport = &http.Transport{
		Proxy:           http.ProxyFromEnvironment,
		TLSClientConfig: &tls.Config{RootCAs: pool},
	}
	return nil
}

// --- discovery ------------------------------------------------------------------
// Endpoint paths are never derivable from the issuer (an IdP proxy may rewrite
// it), so they come from discovery. Cached per issuer.

type discovery struct {
	Issuer        string `json:"_issuer"`
	Authorization string `json:"authorization_endpoint"`
	Token         string `json:"token_endpoint"`
	Device        string `json:"device_authorization_endpoint,omitempty"`
}

func (c *config) discover() (*discovery, error) {
	if !c.NoDiscoCache {
		if raw, err := os.ReadFile(c.Disco); err == nil {
			var d discovery
			if json.Unmarshal(raw, &d) == nil && d.Issuer == c.Issuer && d.Authorization != "" && d.Token != "" {
				return &d, nil
			}
		}
	}
	u := c.Issuer + "/.well-known/openid-configuration"
	resp, err := client.Get(u)
	if err != nil {
		return nil, fmt.Errorf("OIDC discovery failed at %s: %v", u, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("OIDC discovery at %s returned HTTP %d", u, resp.StatusCode)
	}
	var d discovery
	if err := json.NewDecoder(resp.Body).Decode(&d); err != nil {
		return nil, fmt.Errorf("OIDC discovery at %s: %v", u, err)
	}
	if d.Authorization == "" || d.Token == "" {
		return nil, errors.New("discovery document lacks authorization_endpoint or token_endpoint")
	}
	d.Issuer = c.Issuer
	if raw, err := json.Marshal(d); err == nil {
		writeAtomic(c.Disco, raw)
	}
	return &d, nil
}

// --- token endpoint ---------------------------------------------------------------

func (c *config) postToken(fields url.Values) (*token, error) {
	if c.Secret != "" {
		fields.Set("client_secret", c.Secret)
	}
	endpoint := c.TokenEndpoint
	if endpoint == "" {
		d, err := c.discover()
		if err != nil {
			return nil, err
		}
		endpoint = d.Token
	}
	resp, err := client.PostForm(endpoint, fields)
	if err != nil {
		return nil, &authError{msg: "token endpoint unreachable: " + err.Error()}
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != 200 {
		// The IdP puts the actionable part in error / error_description.
		var e struct {
			Error string `json:"error"`
			Desc  string `json:"error_description"`
		}
		detail := strings.TrimSpace(string(body))
		if len(detail) > 600 {
			detail = detail[:600]
		}
		if json.Unmarshal(body, &e) == nil && e.Error != "" {
			detail = e.Error + ": " + first(e.Desc, detail)
		}
		return nil, &authError{msg: fmt.Sprintf("token endpoint returned %d - %s", resp.StatusCode, detail), code: e.Error}
	}
	var t token
	if err := json.Unmarshal(body, &t); err != nil || t.AccessToken == "" {
		return nil, &authError{msg: "token endpoint returned no access_token"}
	}
	return &t, nil
}

// postJSON sends a form and decodes a 200 answer into out.
func (c *config) postJSON(endpoint string, fields url.Values, out any) error {
	resp, err := client.PostForm(endpoint, fields)
	if err != nil {
		return fmt.Errorf("%s unreachable: %v", endpoint, err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != 200 {
		detail := strings.TrimSpace(string(body))
		if len(detail) > 600 {
			detail = detail[:600]
		}
		return fmt.Errorf("%s returned %d - %s", endpoint, resp.StatusCode, detail)
	}
	return json.Unmarshal(body, out)
}

func (c *config) refresh(rt string) (*token, error) {
	t, err := c.postToken(url.Values{
		"grant_type": {"refresh_token"}, "client_id": {c.ClientID},
		"refresh_token": {rt}, "scope": {c.Scope},
	})
	if err != nil {
		return nil, err
	}
	if t.RefreshToken == "" { // not every IdP resends it
		t.RefreshToken = rt
	}
	return t, c.save(t)
}

// --- browser sign-in ------------------------------------------------------------------

func b64url(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func randomString(n int) string {
	b := make([]byte, n)
	rand.Read(b)
	return b64url(b)
}

func (c *config) login(silent bool, timeout time.Duration) (*token, error) {
	// Bind by trying, not by probing: two windows that both probe a port as
	// free then race to bind it, and one loses. 127.0.0.1, not localhost:
	// localhost can resolve to ::1 first and find nothing listening.
	var ln net.Listener
	var port int
	var lastErr error
	for _, p := range c.Ports {
		if l, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", p)); err == nil {
			ln, port = l, p
			break
		} else {
			lastErr = err
		}
	}
	if ln == nil {
		return nil, fmt.Errorf("port %v in use (%v) - close the program using it, or set another AIGW_REDIRECT_URI", c.Ports, lastErr)
	}
	redirect := fmt.Sprintf("http://%s:%d%s", c.RedirectHost, port, c.RedirectPath)

	d, err := c.discover()
	if err != nil {
		ln.Close()
		return nil, err
	}
	verifier := randomString(64)
	sum := sha256.Sum256([]byte(verifier))
	state := randomString(16)
	q := url.Values{
		"client_id": {c.ClientID}, "response_type": {"code"}, "scope": {c.Scope},
		"redirect_uri": {redirect}, "state": {state},
		"code_challenge": {b64url(sum[:])}, "code_challenge_method": {"S256"},
	}
	if c.Audience != "" {
		q.Set("audience", c.Audience)
	}
	if silent {
		q.Set("prompt", "none") // succeeds only if an SSO session is live
	}
	authURL := d.Authorization + "?" + q.Encode()

	type result struct {
		tok *token
		err error
	}
	done := make(chan result, 1)
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		v := r.URL.Query()
		// Browsers preconnect and fetch /favicon.ico. Those must not be
		// mistaken for the callback, and must not end the wait.
		if strings.TrimRight(r.URL.Path, "/") != strings.TrimRight(c.RedirectPath, "/") || (v.Get("code") == "" && v.Get("error") == "") {
			http.NotFound(w, r)
			return
		}
		var res result
		var page string
		switch {
		case v.Get("error") != "":
			res.err = &authError{msg: v.Get("error") + ": " + v.Get("error_description"), code: v.Get("error")}
			if silent {
				page = quietPage // no live session; nothing to show the user
			} else {
				page = c.failPage(v.Get("error"), v.Get("error_description"))
			}
		case v.Get("state") != state:
			res.err = &authError{msg: "state mismatch - possible CSRF, request discarded"}
			page = c.failPage("state mismatch", "Possible CSRF - the request was discarded.")
		default:
			// Redeem before answering, so the page never claims a success the
			// token endpoint then refuses.
			t, err := c.postToken(url.Values{
				"grant_type": {"authorization_code"}, "client_id": {c.ClientID},
				"code": {v.Get("code")}, "redirect_uri": {redirect}, "code_verifier": {verifier},
			})
			if err == nil {
				err = c.save(t)
			}
			if err != nil {
				res.err = err
				page = c.failPage("the identity provider refused to issue a token", err.Error())
			} else {
				res.tok = t
				page = c.okPage(t)
			}
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		io.WriteString(w, page)
		select {
		case done <- res:
		default:
		}
	})
	srv := &http.Server{Handler: mux, ReadHeaderTimeout: 10 * time.Second}
	go srv.Serve(ln)
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		srv.Shutdown(ctx)
	}()

	if silent {
		say("Renewing your session...\n  %s", authURL)
	} else {
		say("Opening browser to sign in...\n  %s", authURL)
	}
	// The URL is printed above, so a browser that will not open is not fatal.
	if err := openBrowser(authURL); err != nil {
		say("aigw-auth: could not open a browser (%v) - open the URL above", err)
	}

	if timeout <= 0 {
		timeout = c.LoginTimeout
		if silent {
			timeout = c.SilentTimeout
		}
	}
	select {
	case res := <-done:
		return res.tok, res.err
	case <-time.After(timeout):
		return nil, &authError{msg: "timed out waiting for sign-in", code: "timeout"}
	}
}
