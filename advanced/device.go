package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"runtime"
	"strconv"
	"time"
)

// --- device sign-in (RFC 8628) ------------------------------------------------
// For a machine without a browser: SSH, a container, a remote VM. The helper
// shows an address and a short code; the user enters the code in a browser on
// any device, the way a TV is signed in to a streaming service.
//
// Claude Code does not show a helper's stderr, so the code would never reach
// the user from inside a request. Device sign-in therefore runs only from
// `aigw-auth login --device` in a terminal; `token` and `header` then renew
// silently with the refresh token.

type deviceStart struct {
	DeviceCode      string `json:"device_code"`
	UserCode        string `json:"user_code"`
	VerificationURI string `json:"verification_uri"`
	// Entra ID calls it verification_url.
	VerificationURL string      `json:"verification_url"`
	Complete        string      `json:"verification_uri_complete"`
	ExpiresIn       json.Number `json:"expires_in"`
	Interval        json.Number `json:"interval"`
}

func (c *config) deviceLogin() (*token, error) {
	c.NoDiscoCache = true // an older cached document may lack the device endpoint
	d, err := c.discover()
	if err != nil {
		return nil, err
	}
	if d.Device == "" {
		return nil, errors.New("this identity provider does not offer device sign-in (no device_authorization_endpoint) - use browser sign-in")
	}
	fields := url.Values{"client_id": {c.ClientID}, "scope": {c.Scope}}
	if c.Audience != "" {
		fields.Set("audience", c.Audience)
	}
	var s deviceStart
	if err := c.postJSON(d.Device, fields, &s); err != nil {
		return nil, err
	}
	addr := first(s.VerificationURI, s.VerificationURL)
	if s.DeviceCode == "" || s.UserCode == "" || addr == "" {
		return nil, errors.New("device authorization answer lacks device_code, user_code or verification_uri")
	}
	say("\nOn any device, open:  %s", addr)
	say("and enter the code:   %s", s.UserCode)
	if s.Complete != "" {
		say("(or open %s, which has the code built in)", s.Complete)
	}
	say("\nWaiting for you to sign in...")

	interval := numOr(s.Interval, 5)
	deadline := time.Now().Add(time.Duration(numOr(s.ExpiresIn, 600)) * time.Second)
	for time.Now().Before(deadline) {
		time.Sleep(time.Duration(interval) * time.Second)
		t, err := c.postToken(url.Values{
			"grant_type":  {"urn:ietf:params:oauth:grant-type:device_code"},
			"client_id":   {c.ClientID},
			"device_code": {s.DeviceCode},
		})
		if err == nil {
			return t, c.save(t)
		}
		var ae *authError
		if !errors.As(err, &ae) {
			return nil, err
		}
		switch ae.code {
		case "authorization_pending":
			continue
		case "slow_down":
			interval += 5
			continue
		}
		return nil, err
	}
	return nil, &authError{msg: "the code expired before sign-in finished - run '" + helperCmd + " login --device' again", code: "timeout"}
}

func numOr(n json.Number, def int) int {
	if v, err := strconv.Atoi(n.String()); err == nil && v > 0 {
		return v
	}
	return def
}

// A session that cannot show a browser: SSH without a forwarded display, or a
// Linux box with no display at all. There the helper suggests device sign-in
// instead of opening a browser nobody will see.
func headless() bool {
	if os.Getenv("SSH_CONNECTION") != "" || os.Getenv("SSH_TTY") != "" {
		return runtime.GOOS != "linux" || os.Getenv("DISPLAY") == ""
	}
	return runtime.GOOS == "linux" && os.Getenv("DISPLAY") == "" && os.Getenv("WAYLAND_DISPLAY") == ""
}

func deviceHint() string {
	return fmt.Sprintf("no browser on this machine - sign in from a terminal with:  %s login --device", selfName())
}

func selfName() string {
	if p, err := os.Executable(); err == nil {
		return p
	}
	return "aigw-auth"
}
