// Package gauthmiddleware provides net/http middleware that authenticates
// users via Google OAuth and issues longer-lived PASETO session tokens in a
// cookie, so users don't have to re-auth with Google on every request.
package gauthmiddleware

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"strings"

	"aidanwoods.dev/go-paseto"
	"golang.org/x/oauth2"
	"golang.org/x/oauth2/endpoints"
)

const defaultCookieName = "auth"

// Config holds everything Middleware needs. All fields except CookieName are
// required.
type Config struct {
	GoogleClientID     string
	GoogleClientSecret string
	// RedirectURL is the OAuth callback URL registered in the Google Cloud
	// console, e.g. "https://app.example.com/auth/callback". The middleware
	// handles requests to its path internally.
	RedirectURL string
	// PasetoKey is the 32-byte symmetric key used to encrypt session tokens
	// (PASETO v4.local). Keep it secret; rotating it invalidates all sessions.
	PasetoKey []byte

	SessionLifetime SessionLifetime
	AllowedUsers    AllowedUsers

	// CookieName is the name of the session cookie. Defaults to "auth". The
	// transient OAuth state cookie is named CookieName + "_state".
	CookieName string

	// Logger is used for auth events (logins, denials, OAuth errors). Defaults
	// to slog.Default(). Pass a logger backed by io.Discard to silence it.
	Logger *slog.Logger
}

// Middleware authenticates requests. Construct with New and apply with Wrap.
type Middleware struct {
	oauth           *oauth2.Config
	pasetoKey       paseto.V4SymmetricKey
	sessionLifetime SessionLifetime
	allowedUsers    AllowedUsers
	cookieName      string
	stateCookieName string
	callbackPath    string
	secureCookies   bool
	userinfoURL     string
	log             *slog.Logger
}

// New validates cfg and returns a ready-to-use Middleware.
func New(cfg Config) (*Middleware, error) {
	if cfg.GoogleClientID == "" || cfg.GoogleClientSecret == "" {
		return nil, errors.New("gauthmiddleware: GoogleClientID and GoogleClientSecret are required")
	}
	if cfg.SessionLifetime == nil {
		return nil, errors.New("gauthmiddleware: SessionLifetime is required")
	}
	if cfg.AllowedUsers == nil {
		return nil, errors.New("gauthmiddleware: AllowedUsers is required")
	}

	ru, err := url.Parse(cfg.RedirectURL)
	if err != nil || ru.Scheme == "" || ru.Host == "" || ru.Path == "" || ru.Path == "/" {
		return nil, errors.New("gauthmiddleware: RedirectURL must be an absolute URL with a non-root path")
	}

	key, err := paseto.V4SymmetricKeyFromBytes(cfg.PasetoKey)
	if err != nil {
		return nil, errors.New("gauthmiddleware: PasetoKey must be 32 bytes")
	}

	cookieName := cfg.CookieName
	if cookieName == "" {
		cookieName = defaultCookieName
	}

	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default()
	}

	return &Middleware{
		oauth: &oauth2.Config{
			ClientID:     cfg.GoogleClientID,
			ClientSecret: cfg.GoogleClientSecret,
			RedirectURL:  cfg.RedirectURL,
			Scopes:       []string{"openid", "email"},
			Endpoint:     endpoints.Google,
		},
		pasetoKey:       key,
		sessionLifetime: cfg.SessionLifetime,
		allowedUsers:    cfg.AllowedUsers,
		cookieName:      cookieName,
		stateCookieName: cookieName + "_state",
		callbackPath:    ru.Path,
		userinfoURL:     defaultUserinfoURL,
		log:             logger,
		// Only send cookies over plaintext HTTP if the redirect URL itself is
		// HTTP, which Google permits only for localhost development.
		secureCookies: strings.EqualFold(ru.Scheme, "https"),
	}, nil
}

// Wrap returns an http.Handler that requires a valid session before invoking
// next. It also serves the OAuth callback path internally.
func (m *Middleware) Wrap(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Already authenticated?
		if c, err := r.Cookie(m.cookieName); err == nil {
			email, err := verifyToken(m.pasetoKey, c.Value)
			if err == nil {
				if r.URL.Path == m.callbackPath {
					// Bookmark / back-button to the callback; nothing to do.
					http.Redirect(w, r, "/", http.StatusFound)
					return
				}
				next.ServeHTTP(w, r.WithContext(withEmail(r.Context(), email)))
				return
			}
			// Invalid or expired: clear it and fall through to login.
			m.log.Debug("gauth: rejecting session cookie", "err", err)
			clearCookie(w, m.cookieName, m.secureCookies)
		}

		if r.URL.Path == m.callbackPath {
			m.handleCallback(w, r)
			return
		}

		m.startLogin(w, r)
	})
}

// Logout clears the session cookie. Note that the underlying token remains
// cryptographically valid until it expires; this only removes it from the
// browser. Callers should typically redirect somewhere afterwards, e.g.:
//
//	mux.HandleFunc("/logout", func(w http.ResponseWriter, r *http.Request) {
//	    m.Logout(w)
//	    http.Redirect(w, r, "/", http.StatusFound)
//	})
func (m *Middleware) Logout(w http.ResponseWriter) {
	clearCookie(w, m.cookieName, m.secureCookies)
}

type ctxKey struct{}

func withEmail(ctx context.Context, email string) context.Context {
	return context.WithValue(ctx, ctxKey{}, email)
}

// EmailFromContext returns the authenticated user's email address if the
// request passed through Wrap successfully.
func EmailFromContext(ctx context.Context) (string, bool) {
	email, ok := ctx.Value(ctxKey{}).(string)
	return email, ok
}
