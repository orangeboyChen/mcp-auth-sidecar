package main

import (
	"crypto/sha256"
	_ "embed"
	"encoding/base64"
	"errors"
	"html/template"
	"net/http"
	"net/url"

	"golang.org/x/crypto/bcrypt"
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
	s.renderLogin(w, session, false)
}

func (s *server) renderLogin(w http.ResponseWriter, session browserSession, badPassword bool) {
	target, _ := url.Parse(session.redirect)
	oidc := ""
	if s.cfg.oidcIssuer != "" {
		oidc = s.cfg.issuerURL.Path + "/oidc/start"
	}
	// Browsers can apply form-action to redirect chains. These same-origin forms
	// may redirect to a registered client callback or the configured OIDC provider.
	w.Header().Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; style-src 'sha256-"+loginStyleHash()+"'")
	// Preserve the Origin header on form submissions while keeping the consent URL out of the referrer.
	w.Header().Set("Referrer-Policy", "strict-origin")
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if badPassword {
		w.WriteHeader(http.StatusUnauthorized)
	}
	_ = loginPage.Execute(w, struct {
		Name, Client, Resource, Redirect, Host, Login, OIDC, ID string
		Loopback, BadPassword, LocalLogin                       bool
		Style                                                   template.CSS
	}{session.name, session.client, s.cfg.resource, session.redirect, target.Host,
		s.cfg.issuerURL.Path + "/login", oidc, session.id, loopbackHost(target.Hostname()), badPassword,
		len(s.cfg.password) > 0, template.CSS(loginCSS)})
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

func (s *server) browserForm(w http.ResponseWriter, r *http.Request) (url.Values, browserSession, bool) {
	if !originAllowed(r, s.cfg.issuerURL) {
		http.Error(w, "Origin not allowed", http.StatusForbidden)
		return nil, browserSession{}, false
	}
	f, ok := readForm(w, r)
	if !ok {
		return nil, browserSession{}, false
	}
	session, ok := s.findSession(w, r, f.Get("session"))
	return f, session, ok
}

func (s *server) login(w http.ResponseWriter, r *http.Request) {
	f, session, ok := s.browserForm(w, r)
	if !ok {
		return
	}
	session.oidcState = ""
	switch f.Get("action") {
	case "deny":
		s.finishBrowser(w, r, session, "")
	case "allow":
		if len(s.cfg.password) == 0 {
			oauthError(w, http.StatusUnauthorized, "access_denied")
			return
		}
		if !s.throttle(w, r, "local-login", 6, 18) {
			return
		}
		username, password := f.Get("username"), f.Get("password")
		if len(password) > 72 || len(password) == 0 {
			s.renderLogin(w, session, true)
			return
		}
		err := bcrypt.CompareHashAndPassword(s.cfg.password, []byte(password))
		if !equalSecret(username, s.cfg.username) || err != nil {
			s.renderLogin(w, session, true)
			return
		}
		s.finishBrowser(w, r, session, "local:"+s.cfg.username)
	default:
		oauthError(w, http.StatusBadRequest, "invalid_request")
	}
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
