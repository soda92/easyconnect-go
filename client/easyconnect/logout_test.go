package easyconnect

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestLogoutUsesSessionToken(t *testing.T) {
	var gotPath, gotQuery, gotCookie string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		gotQuery = r.URL.RawQuery
		gotCookie = r.Header.Get("Cookie")
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	client := NewClient(Options{Server: srv.Listener.Addr().String()})
	client.twfID = "session-token"
	client.httpClient = srv.Client()

	if err := client.Logout(context.Background()); err != nil {
		t.Fatal(err)
	}
	if gotPath != "/por/logout.csp" {
		t.Fatalf("path = %q", gotPath)
	}
	if !strings.Contains(gotQuery, "twfid=session-token") || !strings.Contains(gotQuery, "apiversion=1") {
		t.Fatalf("query = %q", gotQuery)
	}
	if gotCookie != "TWFID=session-token" {
		t.Fatalf("cookie = %q", gotCookie)
	}
}

func TestLogoutWithoutSessionIsNoop(t *testing.T) {
	client := NewClient(Options{Server: "vpn.example.com:443"})
	if err := client.Logout(context.Background()); err != nil {
		t.Fatal(err)
	}
}
