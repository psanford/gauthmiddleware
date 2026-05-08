package gauthmiddleware

import (
	"context"
	"strings"
	"time"
)

// AllowedUsers decides whether an authenticated email address is permitted
// to access the application.
//
// IsAllowed is called once per login, during the OAuth callback. The supplied
// context carries the callback's overall deadline (a few seconds), so
// implementations backed by a database or remote service should respect it.
type AllowedUsers interface {
	IsAllowed(ctx context.Context, email string) (bool, error)
}

// StaticAllowedUsers returns an AllowedUsers backed by a fixed set of email
// addresses. Comparison is case-insensitive and surrounding whitespace is
// ignored.
func StaticAllowedUsers(emails []string) AllowedUsers {
	m := make(staticAllowedUsers, len(emails))
	for _, e := range emails {
		m[strings.ToLower(strings.TrimSpace(e))] = struct{}{}
	}
	return m
}

type staticAllowedUsers map[string]struct{}

func (s staticAllowedUsers) IsAllowed(_ context.Context, email string) (bool, error) {
	_, ok := s[strings.ToLower(email)]
	return ok, nil
}

// SessionLifetime decides when a newly minted session should expire.
type SessionLifetime interface {
	// ExpiresAt returns when a session minted at issuedAt for the given user
	// should expire.
	ExpiresAt(email string, issuedAt time.Time) time.Time
}

// StaticSessionLifetime returns a SessionLifetime that expires sessions a
// fixed duration after they are issued.
func StaticSessionLifetime(d time.Duration) SessionLifetime {
	return staticSessionLifetime(d)
}

type staticSessionLifetime time.Duration

func (s staticSessionLifetime) ExpiresAt(_ string, issuedAt time.Time) time.Time {
	return issuedAt.Add(time.Duration(s))
}
