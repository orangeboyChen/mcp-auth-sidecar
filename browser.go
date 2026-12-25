package main

import (
	"crypto/sha256"
	_ "embed"
	"encoding/base64"
	"errors"
	"html/template"
	"net/http"
	"net/url"
)

//go:embed login.html
var loginHTML string

//go:embed login.css
var loginCSS string

var loginPage = template.Must(template.New("login").Parse(loginHTML))

func loginStyleHash() string {
	hash := sha256.Sum256([]byte(loginCSS))
	return base64.StdEncoding.EncodeToString(hash[:])
}

const browserCookie = "__Host-mcp-auth"

func browserValue(r *http.Request) string {
	cookie, err := r.Cookie(browserCookie)
	if err != nil || !opaqueValue.MatchString(cookie.Value) {
		return ""
	}
	return cookie.Value
}

func (s *server) beginBrowser(w http.ResponseWriter, r *http.Request, c client, redirect, state, proof string) {
	browser := browserValue(r)
	if browser == "" {
		browser = randomValue()
	}
	session := browserSession{
		id: randomValue(), browser: browser, issuer: s.cfg.issuer, resource: s.cfg.resource,
		client: c.id, name: c.name, redirect: redirect, state: state, challenge: proof, refresh: c.refresh,
	}
	if err := s.db.startSession(r.Context(), session); err != nil {
		unavailable(w)
		return
	}
	http.SetCookie(w, &http.Cookie{Name: browserCookie, Value: browser, Path: "/", HttpOnly: true,
		Secure: true, SameSite: http.SameSiteLaxMode, MaxAge: 600})
	s.renderLogin(w, session)
}

func (s *server) renderLogin(w http.ResponseWriter, session browserSession) {
	target, _ := url.Parse(session.redirect)
	// Browsers can apply form-action to redirect chains. These same-origin forms
	// may redirect to a registered client callback or the configured OIDC provider.
	w.Header().Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; style-src 'sha256-"+loginStyleHash()+"'")
	// Preserve the Origin header on form submissions while keeping the consent URL out of the referrer.
	w.Header().Set("Referrer-Policy", "strict-origin")
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_ = loginPage.Execute(w, struct {
		Name, Client, Resource, Redirect, Host, Deny, OIDC, ID string
		Loopback                                               bool
		Style                                                  template.CSS
	}{session.name, session.client, s.cfg.resource, session.redirect, target.Host,
		s.cfg.issuerURL.Path + "/deny", s.cfg.issuerURL.Path + "/oidc/start", session.id,
		loopbackHost(target.Hostname()), template.CSS(loginCSS)})
}

func (s *server) findSession(w http.ResponseWriter, r *http.Request, id string) (browserSession, bool) {
	browser := browserValue(r)
	if browser == "" || !opaqueValue.MatchString(id) {
		oauthError(w, http.StatusBadRequest, "invalid_request")
		return browserSession{}, false
	}
	session, err := s.db.session(r.Context(), browserSession{id: id, browser: browser, issuer: s.cfg.issuer, resource: s.cfg.resource})
	if errors.Is(err, errMissing) {
		oauthError(w, http.StatusBadRequest, "invalid_request")
		return session, false
	}
	if err != nil {
		unavailable(w)
		return session, false
	}
	return session, true
}

func (s *server) browserForm(w http.ResponseWriter, r *http.Request) (browserSession, bool) {
	if !originAllowed(r, s.cfg.issuerURL) {
		http.Error(w, "Origin not allowed", http.StatusForbidden)
		return browserSession{}, false
	}
	f, ok := readForm(w, r)
	if !ok {
		return browserSession{}, false
	}
	return s.findSession(w, r, f.Get("session"))
}

func (s *server) deny(w http.ResponseWriter, r *http.Request) {
	session, ok := s.browserForm(w, r)
	if !ok {
		return
	}
	session.oidcState = ""
	s.finishBrowser(w, r, session, "")
}

func (s *server) finishBrowser(w http.ResponseWriter, r *http.Request, session browserSession, subject string) {
	code := ""
	if subject != "" {
		code = randomValue()
	}
	if err := s.db.finishSession(r.Context(), session, subject, code); err != nil {
		if errors.Is(err, errMissing) {
			oauthError(w, http.StatusBadRequest, "invalid_request")
			return
		}
		unavailable(w)
		return
	}
	target, _ := url.Parse(session.redirect)
	q := target.Query()
	q.Set("iss", s.cfg.issuer)
	if session.state != "" {
		q.Set("state", session.state)
	}
	if code == "" {
		q.Set("error", "access_denied")
	} else {
		q.Set("code", code)
	}
	target.RawQuery = q.Encode()
	w.Header().Set("Location", target.String())
	w.WriteHeader(http.StatusSeeOther)
}
