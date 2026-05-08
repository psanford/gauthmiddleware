package gauthmiddleware

import (
	"fmt"
	"time"

	"aidanwoods.dev/go-paseto"
)

const claimEmail = "email"

// mintToken creates a v4.local PASETO token for the given email, expiring at exp.
func mintToken(key paseto.V4SymmetricKey, email string, issuedAt, exp time.Time) string {
	t := paseto.NewToken()
	t.SetIssuedAt(issuedAt)
	t.SetNotBefore(issuedAt)
	t.SetExpiration(exp)
	t.SetString(claimEmail, email)
	return t.V4Encrypt(key, nil)
}

// verifyToken decrypts and validates a v4.local PASETO token, returning the
// email claim. It enforces iat/nbf/exp.
func verifyToken(key paseto.V4SymmetricKey, raw string) (string, error) {
	parser := paseto.NewParserForValidNow() // ValidAt(now): rejects future iat/nbf and past exp
	t, err := parser.ParseV4Local(key, raw, nil)
	if err != nil {
		return "", err
	}
	email, err := t.GetString(claimEmail)
	if err != nil {
		return "", fmt.Errorf("missing email claim: %w", err)
	}
	if email == "" {
		return "", fmt.Errorf("empty email claim")
	}
	return email, nil
}
