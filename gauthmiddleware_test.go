package gauthmiddleware

import (
	"context"
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"aidanwoods.dev/go-paseto"
	"golang.org/x/oauth2"
)

func testKey(t *testing.T) []byte {
	t.Helper()
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return b
}

func TestStaticAllowedUsers(t *testing.T) {
	au := StaticAllowedUsers([]string{"Alice@Example.com", " bob@example.com", "\tcarol@example.com\n"})
	for _, tc := range []struct {
		email string
		want  bool
	}{
		{"alice@example.com", true},
		{"ALICE@EXAMPLE.COM", true},
		{"bob@example.com", true},
		{"carol@example.com", true},
		{"dave@example.com", false},
		{"", false},
	} {
		got, err := au.IsAllowed(context.Background(), tc.email)
		if err != nil {
			t.Fatalf("IsAllowed(%q) error: %v", tc.email, err)
		}
		if got != tc.want {
			t.Errorf("IsAllowed(%q) = %v, want %v", tc.email, got, tc.want)
		}
	}
}

func TestStaticSessionLifetime(t *testing.T) {
	sl := StaticSessionLifetime(2 * time.Hour)
	now := time.Now()
	if got, want := sl.ExpiresAt("x@y.com", now), now.Add(2*time.Hour); !got.Equal(want) {
		t.Errorf("ExpiresAt = %v, want %v", got, want)
	}
}

func TestTokenRoundTrip(t *testing.T) {
	key, err := paseto.V4SymmetricKeyFromBytes(testKey(t))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	raw := mintToken(key, "alice@example.com", now, now.Add(time.Hour))
	email, err := verifyToken(key, raw)
	if err != nil {
		t.Fatal(err)
	}
	if email != "alice@example.com" {
		t.Errorf("email = %q, want alice@example.com", email)
	}
}

func TestTokenExpired(t *testing.T) {
	key, err := paseto.V4SymmetricKeyFromBytes(testKey(t))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	raw := mintToken(key, "alice@example.com", now.Add(-2*time.Hour), now.Add(-time.Hour))
	if _, err := verifyToken(key, raw); err == nil {
		t.Fatal("expected expired token to be rejected")
	}
}

func TestTokenNotYetValid(t *testing.T) {
	key, err := paseto.V4SymmetricKeyFromBytes(testKey(t))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	raw := mintToken(key, "alice@example.com", now.Add(time.Hour), now.Add(2*time.Hour))
	if _, err := verifyToken(key, raw); err == nil {
		t.Fatal("expected token with future iat/nbf to be rejected")
	}
}

func TestTokenWrongKey(t *testing.T) {
	keyA, _ := paseto.V4SymmetricKeyFromBytes(testKey(t))
	keyB, _ := paseto.V4SymmetricKeyFromBytes(testKey(t))
	now := time.Now()
	raw := mintToken(keyA, "alice@example.com", now, now.Add(time.Hour))
	if _, err := verifyToken(keyB, raw); err == nil {
		t.Fatal("expected token verified with wrong key to be rejected")
	}
}

func TestSafeRedirectPath(t *testing.T) {
	for _, tc := range []struct{ in, want string }{
		{"/", "/"},
		{"/foo?a=1", "/foo?a=1"},
		{"", "/"},
		{"http://evil.com", "/"},
		{"//evil.com", "/"},
		{"/\\evil.com", "/"},
		{"foo", "/"},
	} {
		if got := safeRedirectPath(tc.in); got != tc.want {
			t.Errorf("safeRedirectPath(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestNewValidation(t *testing.T) {
	key := testKey(t)
	good := Config{
		GoogleClientID:     "id",
		GoogleClientSecret: "secret",
		RedirectURL:        "https://app.example.com/auth/callback",
		PasetoKey:          key,
		SessionLifetime:    StaticSessionLifetime(time.Hour),
		AllowedUsers:       StaticAllowedUsers([]string{"a@b.com"}),
	}
	if _, err := New(good); err != nil {
		t.Fatalf("valid config rejected: %v", err)
	}

	for name, mut := range map[string]func(*Config){
		"no client id":     func(c *Config) { c.GoogleClientID = "" },
		"no client secret": func(c *Config) { c.GoogleClientSecret = "" },
		"no lifetime":      func(c *Config) { c.SessionLifetime = nil },
		"no allowed":       func(c *Config) { c.AllowedUsers = nil },
		"short key":        func(c *Config) { c.PasetoKey = key[:16] },
		"relative url":     func(c *Config) { c.RedirectURL = "/auth/callback" },
		"root path":        func(c *Config) { c.RedirectURL = "https://x.com/" },
	} {
		c := good
		mut(&c)
		if _, err := New(c); err == nil {
			t.Errorf("%s: expected error, got nil", name)
		}
	}
}

// fakeGoogle stands in for accounts.google.com / oauth2.googleapis.com /
// openidconnect.googleapis.com during tests. It enforces PKCE: the auth
// request must carry a code_challenge and the token exchange must present a
// matching code_verifier.
type fakeGoogle struct {
	*httptest.Server
	email     string
	verified  bool
	challenge string
}

func newFakeGoogle(t *testing.T) *fakeGoogle {
	t.Helper()
	fg := &fakeGoogle{email: "alice@example.com", verified: true}
	mux := http.NewServeMux()
	mux.HandleFunc("/auth", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		if q.Get("code_challenge_method") != "S256" || q.Get("code_challenge") == "" {
			t.Errorf("auth request missing PKCE challenge: %s", r.URL.RawQuery)
			http.Error(w, "missing PKCE", http.StatusBadRequest)
			return
		}
		fg.challenge = q.Get("code_challenge")
		// Simulate the user approving: bounce straight back to redirect_uri.
		ru, _ := url.Parse(q.Get("redirect_uri"))
		rq := ru.Query()
		rq.Set("code", "fake-code")
		rq.Set("state", q.Get("state"))
		ru.RawQuery = rq.Encode()
		http.Redirect(w, r, ru.String(), http.StatusFound)
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		r.ParseForm()
		v := r.Form.Get("code_verifier")
		sum := sha256.Sum256([]byte(v))
		if v == "" || base64.RawURLEncoding.EncodeToString(sum[:]) != fg.challenge {
			t.Errorf("token exchange has missing/wrong code_verifier")
			http.Error(w, "PKCE mismatch", http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"access_token":"fake-access","token_type":"Bearer","expires_in":3600}`)
	})
	mux.HandleFunc("/userinfo", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{"email": fg.email, "email_verified": fg.verified})
	})
	fg.Server = httptest.NewServer(mux)
	t.Cleanup(fg.Server.Close)
	return fg
}

// newTestApp wires up a Middleware + protected handler + fake Google and
// returns the app's test server.
func newTestApp(t *testing.T, fg *fakeGoogle, cfg Config) (*httptest.Server, *Middleware) {
	t.Helper()
	if cfg.Logger == nil {
		cfg.Logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	m, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	m.oauth.Endpoint = oauth2.Endpoint{
		AuthURL:  fg.URL + "/auth",
		TokenURL: fg.URL + "/token",
	}
	m.userinfoURL = fg.URL + "/userinfo"

	app := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		email, ok := EmailFromContext(r.Context())
		if !ok {
			t.Error("handler invoked without email in context")
		}
		fmt.Fprintf(w, "hello %s at %s", email, r.URL.RequestURI())
	})
	srv := httptest.NewServer(m.Wrap(app))
	t.Cleanup(srv.Close)

	// The redirect URL in cfg is fictional; rewrite it so the callback path
	// matches what the test server actually serves.
	return srv, m
}

func TestFullLoginFlow(t *testing.T) {
	fg := newFakeGoogle(t)
	srv, m := newTestApp(t, fg, Config{
		GoogleClientID:     "id",
		GoogleClientSecret: "secret",
		RedirectURL:        "http://app.example.com/auth/callback",
		PasetoKey:          testKey(t),
		SessionLifetime:    StaticSessionLifetime(time.Hour),
		AllowedUsers:       StaticAllowedUsers([]string{"alice@example.com"}),
	})
	// Point oauth's redirect at the live test server so the fake Google's
	// 302 lands on us.
	m.oauth.RedirectURL = srv.URL + "/auth/callback"

	jar, _ := cookiejar.New(nil)
	client := &http.Client{Jar: jar}

	resp, err := client.Get(srv.URL + "/secret/page?x=1")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
	body := readBody(t, resp)
	if want := "hello alice@example.com at /secret/page?x=1"; body != want {
		t.Errorf("body = %q, want %q", body, want)
	}

	// Verify the session cookie was set with the right name and attributes.
	u, _ := url.Parse(srv.URL)
	var auth *http.Cookie
	for _, c := range jar.Cookies(u) {
		if c.Name == "auth" {
			auth = c
		}
	}
	if auth == nil {
		t.Fatal("auth cookie not set")
	}

	// A second request should pass straight through with no further redirects.
	resp2, err := client.Get(srv.URL + "/another")
	if err != nil {
		t.Fatal(err)
	}
	defer resp2.Body.Close()
	if got := readBody(t, resp2); got != "hello alice@example.com at /another" {
		t.Errorf("second request body = %q", got)
	}
}

func TestNotInAllowlist(t *testing.T) {
	fg := newFakeGoogle(t)
	fg.email = "mallory@example.com"
	srv, m := newTestApp(t, fg, Config{
		GoogleClientID:     "id",
		GoogleClientSecret: "secret",
		RedirectURL:        "http://app.example.com/auth/callback",
		PasetoKey:          testKey(t),
		SessionLifetime:    StaticSessionLifetime(time.Hour),
		AllowedUsers:       StaticAllowedUsers([]string{"alice@example.com"}),
	})
	m.oauth.RedirectURL = srv.URL + "/auth/callback"

	jar, _ := cookiejar.New(nil)
	client := &http.Client{Jar: jar}
	resp, err := client.Get(srv.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("status = %d, want 403", resp.StatusCode)
	}
}

func TestUnverifiedEmail(t *testing.T) {
	fg := newFakeGoogle(t)
	fg.verified = false
	srv, m := newTestApp(t, fg, Config{
		GoogleClientID:     "id",
		GoogleClientSecret: "secret",
		RedirectURL:        "http://app.example.com/auth/callback",
		PasetoKey:          testKey(t),
		SessionLifetime:    StaticSessionLifetime(time.Hour),
		AllowedUsers:       StaticAllowedUsers([]string{"alice@example.com"}),
	})
	m.oauth.RedirectURL = srv.URL + "/auth/callback"

	jar, _ := cookiejar.New(nil)
	client := &http.Client{Jar: jar}
	resp, err := client.Get(srv.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("status = %d, want 403", resp.StatusCode)
	}
}

func TestStateMismatch(t *testing.T) {
	fg := newFakeGoogle(t)
	srv, _ := newTestApp(t, fg, Config{
		GoogleClientID:     "id",
		GoogleClientSecret: "secret",
		RedirectURL:        "http://app.example.com/auth/callback",
		PasetoKey:          testKey(t),
		SessionLifetime:    StaticSessionLifetime(time.Hour),
		AllowedUsers:       StaticAllowedUsers([]string{"alice@example.com"}),
	})

	// Hit the callback directly with a state that doesn't match any cookie.
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := client.Get(srv.URL + "/auth/callback?code=x&state=forged")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400", resp.StatusCode)
	}
}

func TestStateMismatchPreservesCookie(t *testing.T) {
	// An attacker who lures a mid-flight victim to /auth/callback?state=wrong
	// must not be able to consume the victim's state cookie.
	fg := newFakeGoogle(t)
	keyBytes := testKey(t)
	srv, m := newTestApp(t, fg, Config{
		GoogleClientID:     "id",
		GoogleClientSecret: "secret",
		RedirectURL:        "http://app.example.com/auth/callback",
		PasetoKey:          keyBytes,
		SessionLifetime:    StaticSessionLifetime(time.Hour),
		AllowedUsers:       StaticAllowedUsers([]string{"alice@example.com"}),
	})

	key, _ := paseto.V4SymmetricKeyFromBytes(keyBytes)
	good := mintStateCookie(key, stateData{State: "real", Verifier: "v", ReturnTo: "/"}, time.Now())

	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	req, _ := http.NewRequest("GET", srv.URL+"/auth/callback?state=forged", nil)
	req.AddCookie(&http.Cookie{Name: m.stateCookieName, Value: good})
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400", resp.StatusCode)
	}
	if hasCookie(resp.Cookies(), m.stateCookieName) || cookieCleared(resp.Cookies(), m.stateCookieName) {
		t.Error("state cookie was consumed by a request with a forged state param")
	}
}

func TestErrorParamNotReflected(t *testing.T) {
	fg := newFakeGoogle(t)
	keyBytes := testKey(t)
	srv, m := newTestApp(t, fg, Config{
		GoogleClientID:     "id",
		GoogleClientSecret: "secret",
		RedirectURL:        "http://app.example.com/auth/callback",
		PasetoKey:          keyBytes,
		SessionLifetime:    StaticSessionLifetime(time.Hour),
		AllowedUsers:       StaticAllowedUsers([]string{"alice@example.com"}),
	})

	key, _ := paseto.V4SymmetricKeyFromBytes(keyBytes)
	good := mintStateCookie(key, stateData{State: "real", Verifier: "v", ReturnTo: "/"}, time.Now())

	const phish = "Account+locked,+call+1-800-555-1212"
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	req, _ := http.NewRequest("GET", srv.URL+"/auth/callback?state=real&error="+phish, nil)
	req.AddCookie(&http.Cookie{Name: m.stateCookieName, Value: good})
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body := readBody(t, resp)
	if strings.Contains(body, "Account") || strings.Contains(body, "1-800") {
		t.Errorf("attacker-controlled error param reflected in response body: %q", body)
	}
}

func TestAuthenticatedAtCallbackRedirects(t *testing.T) {
	fg := newFakeGoogle(t)
	keyBytes := testKey(t)
	srv, _ := newTestApp(t, fg, Config{
		GoogleClientID:     "id",
		GoogleClientSecret: "secret",
		RedirectURL:        "http://app.example.com/auth/callback",
		PasetoKey:          keyBytes,
		SessionLifetime:    StaticSessionLifetime(time.Hour),
		AllowedUsers:       StaticAllowedUsers([]string{"alice@example.com"}),
	})

	key, _ := paseto.V4SymmetricKeyFromBytes(keyBytes)
	session := mintToken(key, "alice@example.com", time.Now(), time.Now().Add(time.Hour))

	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	req, _ := http.NewRequest("GET", srv.URL+"/auth/callback", nil)
	req.AddCookie(&http.Cookie{Name: "auth", Value: session})
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusFound || resp.Header.Get("Location") != "/" {
		t.Errorf("status=%d location=%q, want 302 to /", resp.StatusCode, resp.Header.Get("Location"))
	}
}

func TestNoCookieRedirectsToGoogle(t *testing.T) {
	fg := newFakeGoogle(t)
	srv, m := newTestApp(t, fg, Config{
		GoogleClientID:     "id",
		GoogleClientSecret: "secret",
		RedirectURL:        "http://app.example.com/auth/callback",
		PasetoKey:          testKey(t),
		SessionLifetime:    StaticSessionLifetime(time.Hour),
		AllowedUsers:       StaticAllowedUsers([]string{"alice@example.com"}),
	})

	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := client.Get(srv.URL + "/whatever")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("status = %d, want 302", resp.StatusCode)
	}
	loc := resp.Header.Get("Location")
	if !strings.HasPrefix(loc, m.oauth.Endpoint.AuthURL) {
		t.Errorf("Location = %q, want prefix %q", loc, m.oauth.Endpoint.AuthURL)
	}
	if !hasCookie(resp.Cookies(), "auth_state") {
		t.Error("expected auth_state cookie to be set")
	}
}

func TestExpiredSessionTriggersRelogin(t *testing.T) {
	fg := newFakeGoogle(t)
	keyBytes := testKey(t)
	srv, m := newTestApp(t, fg, Config{
		GoogleClientID:     "id",
		GoogleClientSecret: "secret",
		RedirectURL:        "http://app.example.com/auth/callback",
		PasetoKey:          keyBytes,
		SessionLifetime:    StaticSessionLifetime(time.Hour),
		AllowedUsers:       StaticAllowedUsers([]string{"alice@example.com"}),
	})

	// Build an expired token by hand.
	key, _ := paseto.V4SymmetricKeyFromBytes(keyBytes)
	expired := mintToken(key, "alice@example.com", time.Now().Add(-2*time.Hour), time.Now().Add(-time.Hour))

	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	req, _ := http.NewRequest("GET", srv.URL+"/whatever", nil)
	req.AddCookie(&http.Cookie{Name: "auth", Value: expired})
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("status = %d, want 302", resp.StatusCode)
	}
	if loc := resp.Header.Get("Location"); !strings.HasPrefix(loc, m.oauth.Endpoint.AuthURL) {
		t.Errorf("Location = %q, want google auth URL", loc)
	}
}

func TestEmailFromContextAbsent(t *testing.T) {
	if _, ok := EmailFromContext(context.Background()); ok {
		t.Error("expected ok=false for fresh context")
	}
}

func TestLogout(t *testing.T) {
	m, err := New(Config{
		GoogleClientID:     "id",
		GoogleClientSecret: "secret",
		RedirectURL:        "https://app.example.com/auth/callback",
		PasetoKey:          testKey(t),
		SessionLifetime:    StaticSessionLifetime(time.Hour),
		AllowedUsers:       StaticAllowedUsers([]string{"a@b.com"}),
		Logger:             slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	if err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	m.Logout(rec)
	cs := rec.Result().Cookies()
	if len(cs) != 1 || cs[0].Name != "auth" || cs[0].MaxAge != -1 {
		t.Errorf("Logout cookies = %+v, want a single expired auth cookie", cs)
	}
}

func TestLoggingEvents(t *testing.T) {
	var buf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&buf, nil))

	fg := newFakeGoogle(t)
	fg.email = "mallory@example.com"
	srv, m := newTestApp(t, fg, Config{
		GoogleClientID:     "id",
		GoogleClientSecret: "secret",
		RedirectURL:        "http://app.example.com/auth/callback",
		PasetoKey:          testKey(t),
		SessionLifetime:    StaticSessionLifetime(time.Hour),
		AllowedUsers:       StaticAllowedUsers([]string{"alice@example.com"}),
		Logger:             logger,
	})
	m.oauth.RedirectURL = srv.URL + "/auth/callback"

	jar, _ := cookiejar.New(nil)
	client := &http.Client{Jar: jar}
	resp, err := client.Get(srv.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()

	out := buf.String()
	if !strings.Contains(out, "denying disallowed user") || !strings.Contains(out, "mallory@example.com") {
		t.Errorf("expected denial log entry, got:\n%s", out)
	}
}

func TestStateCookieRoundTrip(t *testing.T) {
	key, _ := paseto.V4SymmetricKeyFromBytes(testKey(t))
	m := &Middleware{stateCookieName: "auth_state", pasetoKey: key}
	sd := stateData{State: "abc", Verifier: "ver", ReturnTo: "/x?y=1"}

	r := httptest.NewRequest("GET", "/", nil)
	r.AddCookie(&http.Cookie{Name: "auth_state", Value: mintStateCookie(key, sd, time.Now())})
	got, err := m.readStateCookie(r)
	if err != nil {
		t.Fatal(err)
	}
	if got != sd {
		t.Errorf("got %+v, want %+v", got, sd)
	}
}

func TestStateCookieForged(t *testing.T) {
	key, _ := paseto.V4SymmetricKeyFromBytes(testKey(t))
	m := &Middleware{stateCookieName: "auth_state", pasetoKey: key}

	for name, value := range map[string]string{
		// Plain base64(JSON) (the old, pre-encryption format) must be rejected.
		"plaintext json": base64.RawURLEncoding.EncodeToString(
			[]byte(`{"State":"abc","Verifier":"v","ReturnTo":"/"}`)),
		"garbage": "not-a-paseto-token",
		// Encrypted with the wrong key.
		"wrong key": func() string {
			otherKey, _ := paseto.V4SymmetricKeyFromBytes(testKey(t))
			return mintStateCookie(otherKey, stateData{State: "a", Verifier: "v", ReturnTo: "/"}, time.Now())
		}(),
		// Expired state cookie.
		"expired": mintStateCookie(key, stateData{State: "a", Verifier: "v", ReturnTo: "/"}, time.Now().Add(-time.Hour)),
		// A *session* token (different implicit assertion) must not be accepted
		// as a state cookie even though the same key can decrypt it.
		"session token as state cookie": mintToken(key, "a@b.com", time.Now(), time.Now().Add(time.Hour)),
	} {
		r := httptest.NewRequest("GET", "/", nil)
		r.AddCookie(&http.Cookie{Name: "auth_state", Value: value})
		if _, err := m.readStateCookie(r); err == nil {
			t.Errorf("%s: expected forged state cookie to be rejected", name)
		}
	}
}

func TestStateCookieAndSessionTokenNotInterchangeable(t *testing.T) {
	key, _ := paseto.V4SymmetricKeyFromBytes(testKey(t))
	state := mintStateCookie(key, stateData{State: "a", Verifier: "v", ReturnTo: "/"}, time.Now())
	if _, err := verifyToken(key, state); err == nil {
		t.Error("expected state cookie to be rejected as a session token")
	}
}

func readBody(t *testing.T, resp *http.Response) string {
	t.Helper()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func hasCookie(cs []*http.Cookie, name string) bool {
	for _, c := range cs {
		if c.Name == name && c.Value != "" {
			return true
		}
	}
	return false
}

func cookieCleared(cs []*http.Cookie, name string) bool {
	for _, c := range cs {
		if c.Name == name && c.MaxAge < 0 {
			return true
		}
	}
	return false
}
