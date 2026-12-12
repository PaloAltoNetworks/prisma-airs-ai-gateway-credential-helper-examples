package main

import (
	_ "embed"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"html"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Neutral styling. A deployment that wants its own look drops logo.svg and
// brand.css into the brand directory; brand.css is appended after this, so
// it can override any of it.
//
//go:embed page.css
var baseCSS string

type claims map[string]any

func claimsOf(t *token) claims {
	if t == nil {
		return nil
	}
	parts := strings.Split(t.AccessToken, ".")
	if len(parts) != 3 {
		return nil
	}
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(parts[1], "="))
	if err != nil {
		return nil
	}
	var c claims
	if json.Unmarshal(raw, &c) != nil {
		return nil
	}
	return c
}

func (c claims) str(k string) string {
	switch v := c[k].(type) {
	case string:
		return v
	case []any:
		var s []string
		for _, x := range v {
			s = append(s, fmt.Sprint(x))
		}
		return strings.Join(s, " ")
	}
	return ""
}

func (c claims) num(k string) int64 {
	if f, ok := c[k].(float64); ok {
		return int64(f)
	}
	return 0
}

func first(s ...string) string {
	for _, v := range s {
		if v != "" {
			return v
		}
	}
	return ""
}

func esc(s string) string { return html.EscapeString(s) }

func ago(d time.Duration) string {
	s := int(d.Seconds())
	switch {
	case s < 90:
		return fmt.Sprintf("%ds", s)
	case s < 5400:
		return fmt.Sprintf("%dm", s/60)
	}
	return fmt.Sprintf("%dh %dm", s/3600, (s%3600)/60)
}

func (c *config) brand() (logo, css string) {
	if b, err := os.ReadFile(filepath.Join(c.BrandDir, "logo.svg")); err == nil {
		logo = string(b)
	}
	if b, err := os.ReadFile(filepath.Join(c.BrandDir, "brand.css")); err == nil {
		css = string(b)
	}
	return
}

type row struct{ k, v string } // v is already HTML

func (c *config) page(status, name, mail string, rows []row, extra string, bad, closer bool, foot string) string {
	logo, bcss := c.brand()
	var b strings.Builder
	b.WriteString(`<!doctype html><meta charset=utf-8><meta name=viewport content="width=device-width,initial-scale=1">`)
	fmt.Fprintf(&b, `<title>%s &mdash; %s</title><style>%s%s</style>`, esc(status), esc(c.Title), baseCSS, bcss)
	card := "card"
	if bad {
		card += " bad"
	}
	fmt.Fprintf(&b, `<body><div class="%s"><div class="bar"></div><div class="pad"><div class="brand">%s<div class="prod">%s</div></div>`, card, logo, esc(c.Title))
	fmt.Fprintf(&b, `<div class="who"><div class="status">%s</div><div class="name">%s</div>`, esc(status), esc(name))
	if mail != "" {
		fmt.Fprintf(&b, `<div class="mail">%s</div>`, esc(mail))
	}
	b.WriteString(`</div>`)
	var dl strings.Builder
	for _, r := range rows {
		if r.v != "" {
			fmt.Fprintf(&dl, "<dt>%s</dt><dd>%s</dd>", r.k, r.v)
		}
	}
	if dl.Len() > 0 {
		b.WriteString("<dl>" + dl.String() + "</dl>")
	}
	fmt.Fprintf(&b, `%s<p class="foot">%s</p></div></div>`, extra, esc(foot))
	if closer {
		b.WriteString(`<script>setTimeout(function(){window.close()},1200)</script>`)
	}
	b.WriteString(`</body>`)
	return b.String()
}

func (c *config) okPage(t *token) string {
	cl := claimsOf(t)
	if cl == nil {
		cl = claims{}
	}
	name := first(cl.str("name"), cl.str("preferred_username"), cl.str("sub"), "Signed in")
	mail := first(cl.str("email_id"), cl.str("email"), cl.str("preferred_username"))
	if mail == name {
		mail = ""
	}
	now := time.Now()
	rows := []row{
		{"Gateway", esc(c.BaseURL)},
		{"Workspace", esc(cl.str("portkey_workspace"))},
		{"Permissions", esc(first(cl.str("scope"), cl.str("scp"), cl.str("scopes")))},
	}
	if exp := cl.num("exp"); exp > 0 {
		iat := cl.num("iat")
		if iat == 0 {
			iat = now.Unix()
		}
		rows = append(rows, row{"Access token", fmt.Sprintf("%d min <span class=note>&middot; expires %s</span>",
			(exp-iat)/60, time.Unix(exp, 0).Format("15:04"))})
	}
	if t.RefreshToken != "" {
		rows = append(rows, row{"Refresh token", "issued"})
	}
	// auth_time is when the SSO session began, not the last MFA prompt.
	if at := cl.num("auth_time"); at > 0 {
		rows = append(rows, row{"SSO session started", fmt.Sprintf("%s <span class=note>&middot; %s ago</span>",
			time.Unix(at, 0).Format("15:04"), ago(now.Sub(time.Unix(at, 0))))})
	}
	rows = append(rows, row{"OIDC application", esc(first(cl.str("app_id"), cl.str("azp"), cl.str("client_id")))},
		row{"Identity provider", esc(cl.str("iss"))})
	return c.page("Signed in", name, mail, rows, "", false, true,
		"You can close this window - your coding agent continues on its own.")
}

func (c *config) failPage(title, detail string) string {
	extra := ""
	if detail != "" {
		extra = `<p class="err">` + esc(detail) + `</p>`
	}
	return c.page("Sign-in failed", title,
		"", []row{{"Gateway", esc(c.BaseURL)}, {"Identity provider", esc(c.Issuer)}},
		extra, true, false,
		"Your coding agent cannot reach the gateway until this succeeds. Close this window and try again, or run 'aigw-auth login' in a terminal.")
}

const quietPage = `<!doctype html><meta charset=utf-8><title>Renewing</title><body style="background:#141414"></body>` +
	`<script>setTimeout(function(){window.close()},200)</script>`

// Only after an interactive sign-in: one per token lifetime would be noise.
func notifySignedIn(c *config, t *token) {
	cl := claimsOf(t)
	if cl == nil {
		cl = claims{}
	}
	who := first(cl.str("email_id"), cl.str("email"), cl.str("preferred_username"), cl.str("sub"))
	host := ""
	if u, err := url.Parse(c.BaseURL); err == nil {
		host = u.Hostname()
	}
	var bits []string
	for _, s := range []string{cl.str("portkey_workspace"), host} {
		if s != "" {
			bits = append(bits, s)
		}
	}
	sub := "Signed in"
	if who != "" {
		sub = "Signed in as " + who
	}
	notify(c.Title, sub, first(strings.Join(bits, " · "), "Session active"))
}
