package main

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

type token struct {
	AccessToken  string `json:"access_token"`
	RefreshToken string `json:"refresh_token,omitempty"`
	IDToken      string `json:"id_token,omitempty"`
	TokenType    string `json:"token_type,omitempty"`
	Scope        string `json:"scope,omitempty"`
	ExpiresIn    int64  `json:"expires_in,omitempty"`
	ExpiresAt    int64  `json:"expires_at"`
}

func (t *token) valid(margin time.Duration) bool {
	return t != nil && t.AccessToken != "" && t.ExpiresAt > time.Now().Add(margin).Unix()
}

// --- cache -------------------------------------------------------------------
// Where the token is kept:
// macOS: the login keychain, readable without a prompt only by this program.
// Windows: a file encrypted with DPAPI ("dpapi:" + base64). Windows ties the
// key to the user's login, so only this user on this machine can decrypt it.
// If encryption fails, the token is not saved at all.
// Linux: WARNING - Linux has no built-in keychain like macOS and Windows, so
// the token is not always encrypted. The helper uses the kernel keyring
// (keychain_linux.go): memory only, never written to disk, gone after a
// restart. Where that is blocked, as in most containers, it falls back to a
// file readable only by this user, NOT encrypted.

func (c *config) useKeychain() bool { return c.Store == "keychain" }

func parseToken(raw []byte) *token {
	if s := strings.TrimSpace(string(raw)); strings.HasPrefix(s, "dpapi:") {
		enc, err := base64.StdEncoding.DecodeString(s[6:])
		if err != nil {
			return nil
		}
		if raw, err = unprotect(enc); err != nil {
			return nil
		}
	}
	var t token
	if json.Unmarshal(raw, &t) != nil {
		return nil
	}
	return &t
}

func (c *config) load() *token {
	if c.useKeychain() {
		raw, err := secureLoad(c.Cache)
		if err == nil {
			return parseToken(raw)
		}
		if !errors.Is(err, errNotFound) {
			say("aigw-auth: %v", err)
			return nil
		}
		// Nothing in the keychain yet: move a token an earlier version left in
		// a file, then delete the file, so no plain-text copy stays behind.
		raw, err = os.ReadFile(c.Cache)
		if err != nil {
			return nil
		}
		t := parseToken(raw)
		if t != nil && secureSave(c.Cache, raw) == nil {
			os.Remove(c.Cache)
		}
		return t
	}
	raw, err := os.ReadFile(c.Cache)
	if err != nil {
		return nil
	}
	return parseToken(raw)
}

func (c *config) save(t *token) error {
	if t.ExpiresIn <= 0 {
		t.ExpiresIn = 3600
	}
	t.ExpiresAt = time.Now().Unix() + t.ExpiresIn
	raw, err := json.Marshal(t)
	if err != nil {
		return err
	}
	if c.useKeychain() {
		// No silent fallback to a file: a plain-text token is what this avoids.
		if err := secureSave(c.Cache, raw); err != nil {
			return err
		}
		os.Remove(c.Cache)
		return nil
	}
	// Windows: encrypt with DPAPI. No fallback to plain text.
	if enc, ok := protect(raw); ok {
		return writeAtomic(c.Cache, []byte("dpapi:"+base64.StdEncoding.EncodeToString(enc)))
	}
	if runtime.GOOS == "windows" {
		return errors.New("windows could not encrypt the token (DPAPI), so it was not saved")
	}
	// Linux without a usable kernel keyring (for example in a container).
	// warnIfPlaintext tells the user after login and in status.
	return writeAtomic(c.Cache, raw)
}

// warnIfPlaintext tells the user, in capitals, when the token sits in a file
// that is not encrypted: Linux without a usable kernel keyring, as in most
// containers.
func (c *config) warnIfPlaintext() {
	if c.useKeychain() || runtime.GOOS == "windows" {
		return
	}
	raw, err := os.ReadFile(c.Cache)
	if err != nil || strings.HasPrefix(string(raw), "dpapi:") {
		return
	}
	say("\nWARNING: YOUR TOKEN IS SAVED NOT ENCRYPTED IN %s.\n"+
		"THIS LINUX SYSTEM HAS NO USABLE KERNEL KEYRING, AS IN MOST CONTAINERS.\n"+
		"ONLY YOUR USER ACCOUNT CAN READ THE FILE, BUT SO CAN ANYONE WHO CAN ACT AS YOU OR AS ROOT.\n"+
		"TO DELETE IT WHEN YOU NO LONGER NEED IT, RUN: %s logout", c.Cache, helperCmd)
}

// forget removes the saved token of this profile, or of every profile.
func (c *config) forget(all bool) error {
	os.Remove(c.Cache)
	os.Remove(c.RenewMark)
	if all {
		matches, _ := filepath.Glob(filepath.Join(c.Dir, "token*.json*"))
		for _, m := range matches {
			if !strings.HasSuffix(m, ".lock") {
				os.Remove(m)
			}
		}
	}
	if secureStoreName() == "" {
		return nil
	}
	if all {
		return secureDelete("")
	}
	return secureDelete(c.Cache)
}

// Write to a temporary file and rename over the target: a background renewal
// may be writing at the same moment, and a reader must never see half a file.
// os.Rename replaces an existing file on Windows too.
func writeAtomic(path string, data []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), filepath.Base(path)+".*.tmp")
	if err != nil {
		return err
	}
	if _, err = tmp.Write(data); err == nil {
		err = tmp.Chmod(0o600)
	}
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(tmp.Name(), path)
	}
	if err != nil {
		os.Remove(tmp.Name())
	}
	return err
}

// --- the escalation ---------------------------------------------------------

// interactive: true for apiKeyHelper, which may wait minutes for a browser
// sign-in; false for customHeadersHelper, which Claude Code stops after 30s.
func (c *config) token(interactive bool) (*token, error) {
	if t := c.load(); t.valid(time.Minute) {
		c.maybePrerenew(t)
		return t, nil
	}
	if err := c.needIdP(); err != nil {
		return nil, err
	}

	// Everything past the cache happens under one lock: a refresh as well as a
	// sign-in. With token rotation, two processes refreshing with the same
	// refresh token means the second one presents a token the IdP has just
	// retired; several Claude Code windows expire at the same moment, so that
	// race is the normal case, not a rare one. While waiting, keep checking the
	// cache - whoever holds the lock is usually about to fill it.
	wait := c.LoginTimeout + time.Minute
	if !interactive {
		wait = 20 * time.Second
	}
	lock, t := c.waitLock(wait)
	if t != nil {
		return t, nil
	}
	if lock == nil {
		return nil, fmt.Errorf("another sign-in is still running - run '%s login' in a terminal", helperCmd)
	}
	defer lock.release()

	t = c.load()
	if t.valid(time.Minute) {
		return t, nil
	}
	if t != nil && t.RefreshToken != "" { // rung 2
		if nt, err := c.refresh(t.RefreshToken); err == nil {
			c.maybePrerenew(nt)
			return nt, nil
		}
	}
	if c.NoBrowser {
		return nil, fmt.Errorf("no valid token and AIGW_NO_BROWSER is set - run '%s login'", helperCmd)
	}
	if headless() {
		return nil, errors.New(deviceHint())
	}
	if !interactive {
		lock.release()
		return c.signInInBackground()
	}
	notify(c.Title, "Authentication required", "Opening your browser to sign in.")
	nt, err := c.login(false, 0) // rung 3
	var ae *authError
	if errors.As(err, &ae) && ae.code == "timeout" {
		// Nothing came back at all. The IdP may still have signed the user
		// in: an error on its own pages never redirects here. A second
		// authorize closes itself at once if the session is live.
		say("aigw-auth: no response from the browser; trying once more in case the sign-in did go through")
		nt, err = c.login(false, 0)
	}
	if err != nil {
		return nil, err
	}
	notifySignedIn(c, nt)
	return nt, nil
}

// signInInBackground starts a browser sign-in in its own process, which may
// take minutes, and waits a little for it. If the user is quick (or SSO is
// still live), this request gets the token; otherwise Claude Code runs the
// helper again on the next request, or after the gateway's 401, and finds it.
func (c *config) signInInBackground() (*token, error) {
	mark := c.Cache + ".signin"
	if fi, err := os.Stat(mark); err != nil || time.Since(fi.ModTime()) > c.LoginTimeout {
		writeAtomic(mark, []byte("1"))
		if self, err := os.Executable(); err == nil {
			cmd := exec.Command(self, "login")
			detach(cmd)
			if cmd.Start() == nil {
				cmd.Process.Release()
			}
		}
		notify(c.Title, "Authentication required", "Opening your browser to sign in.")
	}
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		if t := c.load(); t.valid(time.Minute) {
			os.Remove(mark)
			return t, nil
		}
		time.Sleep(500 * time.Millisecond)
	}
	return nil, errors.New("finish signing in in the browser, then send your message again")
}

// waitLock returns the lock, or a valid token that appeared while waiting, or
// neither if the wait ran out.
func (c *config) waitLock(max time.Duration) (*fileLock, *token) {
	deadline := time.Now().Add(max)
	for {
		if l, err := tryLock(c.LockFile); err == nil {
			return l, nil
		}
		if t := c.load(); t.valid(time.Minute) {
			return nil, t
		}
		if time.Now().After(deadline) {
			return nil, nil
		}
		time.Sleep(500 * time.Millisecond)
	}
}

// Renew in the background once the token is close to expiry, so the request
// that would otherwise pay for the round trip finds a fresh token instead.
func (c *config) maybePrerenew(t *token) {
	if c.NoBrowser || c.RenewAhead <= 0 || c.needIdP() != nil {
		return
	}
	left := time.Until(time.Unix(t.ExpiresAt, 0))
	if left <= 0 || left >= c.RenewAhead {
		return
	}
	// Only stops a burst of calls from starting a burst of renewals; the
	// renewal itself is serialised by the lock.
	if fi, err := os.Stat(c.RenewMark); err == nil && time.Since(fi.ModTime()) < 3*time.Minute {
		return
	}
	writeAtomic(c.RenewMark, []byte("1"))
	self, err := os.Executable()
	if err != nil {
		return
	}
	cmd := exec.Command(self, "_prerenew")
	detach(cmd)
	if cmd.Start() == nil {
		cmd.Process.Release()
	}
}

// Silent rungs only: this must never surprise anyone with a login page.
func (c *config) prerenew() {
	defer os.Remove(c.RenewMark)
	lock, err := tryLock(c.LockFile)
	if err != nil {
		return // someone else is already at it
	}
	defer lock.release()
	t := c.load()
	if t == nil || time.Until(time.Unix(t.ExpiresAt, 0)) >= c.RenewAhead {
		return // renewed meanwhile
	}
	if t.RefreshToken != "" {
		if _, err := c.refresh(t.RefreshToken); err == nil {
			return
		}
	}
	c.login(true, 0)
}
