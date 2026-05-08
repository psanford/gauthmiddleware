# gauthmiddleware

`net/http` middleware that authenticates users with Google OAuth and issues
longer-lived [PASETO](https://paseto.io/) session tokens, so users only have to
go through the Google login flow occasionally instead of every hour.

Designed for small internal apps with a known set of users.

## How it works

1. A request arrives without a valid session cookie.
2. The middleware redirects the browser to Google's login page (with CSRF
   `state` and a PKCE challenge).
3. Google redirects back to the configured callback URL with an authorization
   code.
4. The middleware exchanges the code, fetches the user's email from Google's
   userinfo endpoint, and checks it against your allowlist.
5. If allowed, it mints a PASETO `v4.local` token, sets it as an `HttpOnly`
   cookie, and redirects the user back to the page they were headed to.
6. Subsequent requests are authenticated by verifying the cookie locally — no
   round trip to Google until the token expires.

The Google credential is used exactly once per login and never stored.

## Usage

```go
package main

import (
    "log"
    "net/http"
    "time"

    "github.com/psanford/gauthmiddleware"
)

func main() {
    auth, err := gauthmiddleware.New(gauthmiddleware.Config{
        GoogleClientID:     "your-client-id",
        GoogleClientSecret: "your-client-secret",
        RedirectURL:        "https://app.example.com/auth/callback",
        PasetoKey:          mustLoadKey(), // 32 bytes, keep secret
        SessionLifetime:    gauthmiddleware.StaticSessionLifetime(7 * 24 * time.Hour),
        AllowedUsers:       gauthmiddleware.StaticAllowedUsers([]string{"alice@example.com"}),
    })
    if err != nil {
        log.Fatal(err)
    }

    mux := http.NewServeMux()
    mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
        email, _ := gauthmiddleware.EmailFromContext(r.Context())
        // ...
    })

    log.Fatal(http.ListenAndServe(":8080", auth.Wrap(mux)))
}
```

A runnable version is in [`examples/simple`](examples/simple).

## Configuration

| Field | Required | Notes |
|---|---|---|
| `GoogleClientID` / `GoogleClientSecret` | yes | From the [Google Cloud console](https://console.cloud.google.com/apis/credentials). |
| `RedirectURL` | yes | Must be an absolute URL with a non-root path, registered as an authorized redirect URI in Google Cloud. The middleware serves this path internally; don't route anything else there. |
| `PasetoKey` | yes | 32-byte symmetric key (`openssl rand -hex 32` then hex-decode). Rotating it invalidates all sessions. |
| `SessionLifetime` | yes | When sessions expire. See below. |
| `AllowedUsers` | yes | Who's allowed in. See below. |
| `CookieName` | no | Defaults to `auth`. The transient OAuth state cookie is `<CookieName>_state`. |
| `Logger` | no | A `*slog.Logger`. Defaults to `slog.Default()`. Pass a discard logger to silence. |

If `RedirectURL` is `https://`, cookies are marked `Secure`. If it's `http://`
(which Google only allows for `localhost`), they aren't, so local dev works
without TLS.

## Extending

Both policy decisions are interfaces, so you can plug in anything:

```go
type AllowedUsers interface {
    IsAllowed(ctx context.Context, email string) (bool, error)
}

type SessionLifetime interface {
    ExpiresAt(email string, issuedAt time.Time) time.Time
}
```

The built-in `StaticAllowedUsers([]string)` and
`StaticSessionLifetime(time.Duration)` cover the common case. Implement the
interface yourself if you need a database lookup, a domain check, per-user
session lengths, etc.

## Logout

```go
mux.HandleFunc("/logout", func(w http.ResponseWriter, r *http.Request) {
    auth.Logout(w)
    http.Redirect(w, r, "/", http.StatusFound)
})
```

This clears the session cookie. Tokens are stateless, so a copy of the token
remains cryptographically valid until it expires — there's no server-side
revocation. Choose a `SessionLifetime` you're comfortable with, or rotate
`PasetoKey` to invalidate everything at once.

## Security notes

- Session tokens are PASETO `v4.local` (XChaCha20-Poly1305), encrypted and
  authenticated with `PasetoKey`. Claims are `email`, `iat`, `nbf`, `exp`.
- The OAuth flow uses a `state` parameter (CSRF protection) and PKCE
  (`S256`). Both are stored in a short-lived `HttpOnly` cookie that is itself
  PASETO-encrypted with `PasetoKey`, so it cannot be forged by anything that
  can write cookies for the host.
- Cookies are `HttpOnly`, `SameSite=Lax`, and `Secure` when the redirect URL
  is HTTPS.
- Post-login redirect targets are restricted to same-site relative paths to
  prevent open redirects.
- Unverified Google emails are rejected.

## Limitations

- The middleware assumes browser navigation: an unauthenticated request gets
  a `302` to Google's HTML login page, regardless of method or `Accept`
  header. API/XHR clients should be served from a route that isn't wrapped,
  or should treat a redirect to `accounts.google.com` as "unauthenticated."
- Tokens are stateless. There is no per-session revocation — see the Logout
  section above.
