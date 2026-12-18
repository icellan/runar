package main

import (
	"os"
	"regexp"
	"testing"
)

// F-0647: both demos set a session cookie with Path "/" and default to
// localhost ports 8080 and 8081. Cookies are scoped by host, not port, so two
// demos sharing a cookie name overwrote each other's cookie on every switch,
// orphaning the previous game (and its in-memory keys).
//
// Proves: this package's sessionCookieName differs from the sibling demo's,
// read from the sibling's session.go source (the two are separate main
// packages and cannot import each other). Does not prove: that a browser
// keeps both cookies; that either name is unique against any other app on the
// same host.
func TestSessionCookieNameDiffersFromSiblingDemo(t *testing.T) {
	sibling := "../webapp-blackjack/session.go"
	src, err := os.ReadFile(sibling)
	if err != nil {
		t.Fatalf("read sibling demo source: %v", err)
	}
	m := regexp.MustCompile(`(?m)^const sessionCookieName = "([^"]+)"`).FindSubmatch(src)
	if m == nil {
		t.Fatalf("sessionCookieName constant not found in %s", sibling)
	}
	if string(m[1]) == sessionCookieName {
		t.Fatalf("both demos use the session cookie name %q; on localhost they clobber each other's sessions", sessionCookieName)
	}
}
