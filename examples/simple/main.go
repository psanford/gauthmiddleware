// Command simple is a minimal example of using gauthmiddleware.
//
// Setup:
//
//  1. Create an OAuth 2.0 Client ID in the Google Cloud console
//     (https://console.cloud.google.com/apis/credentials), type "Web
//     application", with an authorized redirect URI of
//     http://localhost:8080/auth/callback.
//
//  2. Generate a 32-byte PASETO key:
//
//     openssl rand -hex 32
//
//  3. Run:
//
//     GOOGLE_CLIENT_ID=... \
//     GOOGLE_CLIENT_SECRET=... \
//     PASETO_KEY=... \
//     ALLOWED_EMAILS=you@example.com,friend@example.com \
//     go run ./examples/simple
//
//  4. Open http://localhost:8080
//
// If PASETO_KEY is unset a random key is generated, which means all sessions
// are invalidated on restart. Fine for trying it out, not for real use.
package main

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"log"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/psanford/gauthmiddleware"
)

func main() {
	key := mustKey()

	auth, err := gauthmiddleware.New(gauthmiddleware.Config{
		GoogleClientID:     mustEnv("GOOGLE_CLIENT_ID"),
		GoogleClientSecret: mustEnv("GOOGLE_CLIENT_SECRET"),
		RedirectURL:        "http://localhost:8080/auth/callback",
		PasetoKey:          key,
		SessionLifetime:    gauthmiddleware.StaticSessionLifetime(7 * 24 * time.Hour),
		AllowedUsers:       gauthmiddleware.StaticAllowedUsers(strings.Split(mustEnv("ALLOWED_EMAILS"), ",")),
	})
	if err != nil {
		log.Fatal(err)
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		email, _ := gauthmiddleware.EmailFromContext(r.Context())
		fmt.Fprintf(w, "Hello, %s!\n\nVisit /logout to sign out.\n", email)
	})
	mux.HandleFunc("/logout", func(w http.ResponseWriter, r *http.Request) {
		auth.Logout(w)
		http.Redirect(w, r, "/", http.StatusFound)
	})

	log.Println("listening on http://localhost:8080")
	log.Fatal(http.ListenAndServe(":8080", auth.Wrap(mux)))
}

func mustEnv(k string) string {
	v := os.Getenv(k)
	if v == "" {
		log.Fatalf("%s is required", k)
	}
	return v
}

func mustKey() []byte {
	if h := os.Getenv("PASETO_KEY"); h != "" {
		b, err := hex.DecodeString(h)
		if err != nil || len(b) != 32 {
			log.Fatal("PASETO_KEY must be 64 hex characters (32 bytes)")
		}
		return b
	}
	log.Println("warning: PASETO_KEY not set; generating an ephemeral key (sessions won't survive restart)")
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		log.Fatal(err)
	}
	return b
}
