package gauthmiddleware

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"aidanwoods.dev/go-paseto"
	"golang.org/x/oauth2"
)

const (
	defaultUserinfoURL = "https://openidconnect.googleapis.com/v1/userinfo"
	stateCookieAge     = 10 * time.Minute

	// callbackTimeout bounds the entire OAuth callback: the code exchange and
	// userinfo round-trips to Google and the AllowedUsers.IsAllowed check.
	callbackTimeout = 10 * time.Second
)

// stateAssertion is the implicit assertion used when encrypting the transient
// OAuth state cookie. It is distinct from the (currently nil) session-token
// assertion, so a state cookie can never be replayed as a session and vice
// versa.
var stateAssertion = []byte("gauthmiddleware:state")

// stateData is carried, encrypted, in a short-lived cookie while the user is
// bounced through Google. It holds the CSRF state token, the PKCE verifier,
// and the URL to return to.
type stateData struct {
	State    string
	Verifier string
	ReturnTo string
}

// startLogin sets a state cookie and redirects the browser to Google's
// consent/login page.
func (m *Middleware) startLogin(w http.ResponseWriter, r *http.Request) {
	state, err := randomToken()
	if err != nil {
		m.log.Error("gauth: could not generate state token", "err", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	verifier := oauth2.GenerateVerifier()
	sd := stateData{State: state, Verifier: verifier, ReturnTo: r.URL.RequestURI()}

	http.SetCookie(w, &http.Cookie{
		Name:     m.stateCookieName,
		Value:    mintStateCookie(m.pasetoKey, sd, time.Now()),
		Path:     "/",
		MaxAge:   int(stateCookieAge.Seconds()),
		HttpOnly: true,
		Secure:   m.secureCookies,
		SameSite: http.SameSiteLaxMode,
	})

	http.Redirect(w, r, m.oauth.AuthCodeURL(state, oauth2.S256ChallengeOption(verifier)), http.StatusFound)
}

// handleCallback completes the OAuth flow: verifies state, exchanges the code,
// fetches the user's identity, checks the allowlist, mints a session, and
// redirects back to where the user was headed.
func (m *Middleware) handleCallback(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), callbackTimeout)
	defer cancel()

	sd, err := m.readStateCookie(r)
	if err != nil {
		m.log.Warn("gauth: callback with missing/invalid state cookie", "err", err)
		http.Error(w, "missing or invalid login state; please try again", http.StatusBadRequest)
		return
	}

	gotState := r.URL.Query().Get("state")
	if gotState == "" || subtle.ConstantTimeCompare([]byte(gotState), []byte(sd.State)) != 1 {
		// Do not consume the cookie: this request did not originate from a
		// real provider callback, and the user may still have one in flight.
		m.log.Warn("gauth: state mismatch")
		http.Error(w, "state mismatch; please try again", http.StatusBadRequest)
		return
	}

	// State validated — consume the one-time state cookie.
	clearCookie(w, m.stateCookieName, m.secureCookies)

	if errCode := r.URL.Query().Get("error"); errCode != "" {
		// errCode is attacker-influenced; log it but never reflect it.
		m.log.Warn("gauth: provider returned error", "error", errCode)
		http.Error(w, "login was not completed; please try again", http.StatusBadRequest)
		return
	}

	code := r.URL.Query().Get("code")
	if code == "" {
		m.log.Warn("gauth: callback missing authorization code")
		http.Error(w, "missing authorization code", http.StatusBadRequest)
		return
	}

	tok, err := m.oauth.Exchange(ctx, code, oauth2.VerifierOption(sd.Verifier))
	if err != nil {
		m.log.Error("gauth: code exchange failed", "err", err)
		http.Error(w, "code exchange failed", http.StatusBadGateway)
		return
	}

	email, verified, err := m.fetchUserInfo(ctx, tok)
	if err != nil {
		m.log.Error("gauth: userinfo fetch failed", "err", err)
		http.Error(w, "could not fetch user info", http.StatusBadGateway)
		return
	}
	if !verified {
		m.log.Warn("gauth: denying unverified email", "email", email)
		http.Error(w, "email address not verified", http.StatusForbidden)
		return
	}

	allowed, err := m.allowedUsers.IsAllowed(ctx, email)
	if err != nil {
		m.log.Error("gauth: allowlist check failed", "email", email, "err", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	if !allowed {
		m.log.Warn("gauth: denying disallowed user", "email", email)
		http.Error(w, "access denied", http.StatusForbidden)
		return
	}

	now := time.Now()
	exp := m.sessionLifetime.ExpiresAt(email, now)
	if !exp.After(now) {
		m.log.Error("gauth: SessionLifetime returned expiry in the past", "email", email, "expiresAt", exp)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}

	http.SetCookie(w, &http.Cookie{
		Name:     m.cookieName,
		Value:    mintToken(m.pasetoKey, email, now, exp),
		Path:     "/",
		Expires:  exp,
		HttpOnly: true,
		Secure:   m.secureCookies,
		SameSite: http.SameSiteLaxMode,
	})

	m.log.Info("gauth: login successful", "email", email, "expiresAt", exp)
	http.Redirect(w, r, safeRedirectPath(sd.ReturnTo), http.StatusFound)
}

// fetchUserInfo calls Google's OIDC userinfo endpoint using the freshly
// exchanged access token and returns the user's email and verification status.
func (m *Middleware) fetchUserInfo(ctx context.Context, tok *oauth2.Token) (email string, verified bool, err error) {
	client := m.oauth.Client(ctx, tok)
	resp, err := client.Get(m.userinfoURL)
	if err != nil {
		return "", false, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", false, fmt.Errorf("userinfo returned %d", resp.StatusCode)
	}
	var ui struct {
		Email         string `json:"email"`
		EmailVerified bool   `json:"email_verified"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<16)).Decode(&ui); err != nil {
		return "", false, err
	}
	if ui.Email == "" {
		return "", false, fmt.Errorf("userinfo response missing email")
	}
	return ui.Email, ui.EmailVerified, nil
}

// mintStateCookie encrypts the OAuth state bundle into a short-lived PASETO
// v4.local token. Encrypting (rather than just base64-encoding) prevents
// anything able to write a cookie for this host from forging a state bundle.
func mintStateCookie(key paseto.V4SymmetricKey, sd stateData, now time.Time) string {
	t := paseto.NewToken()
	t.SetIssuedAt(now)
	t.SetNotBefore(now)
	t.SetExpiration(now.Add(stateCookieAge))
	t.SetString("s", sd.State)
	t.SetString("v", sd.Verifier)
	t.SetString("r", sd.ReturnTo)
	return t.V4Encrypt(key, stateAssertion)
}

func (m *Middleware) readStateCookie(r *http.Request) (stateData, error) {
	var sd stateData
	c, err := r.Cookie(m.stateCookieName)
	if err != nil {
		return sd, err
	}
	parser := paseto.NewParserForValidNow()
	t, err := parser.ParseV4Local(m.pasetoKey, c.Value, stateAssertion)
	if err != nil {
		return sd, err
	}
	if sd.State, err = t.GetString("s"); err != nil {
		return sd, err
	}
	if sd.Verifier, err = t.GetString("v"); err != nil {
		return sd, err
	}
	if sd.ReturnTo, err = t.GetString("r"); err != nil {
		return sd, err
	}
	if sd.State == "" || sd.Verifier == "" {
		return sd, fmt.Errorf("incomplete state data")
	}
	return sd, nil
}

func clearCookie(w http.ResponseWriter, name string, secure bool) {
	http.SetCookie(w, &http.Cookie{
		Name:     name,
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		HttpOnly: true,
		Secure:   secure,
		SameSite: http.SameSiteLaxMode,
	})
}

func randomToken() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// safeRedirectPath returns p if it is a same-site relative path, otherwise "/".
// This prevents an open-redirect via a forged state cookie.
func safeRedirectPath(p string) string {
	if p == "" || !strings.HasPrefix(p, "/") || strings.HasPrefix(p, "//") || strings.HasPrefix(p, "/\\") {
		return "/"
	}
	return p
}
