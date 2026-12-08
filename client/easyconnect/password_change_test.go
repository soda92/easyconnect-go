package easyconnect

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func newPasswordChangeClient(t *testing.T, handler http.HandlerFunc) (*Client, *httptest.Server) {
	t.Helper()
	srv := httptest.NewTLSServer(handler)
	t.Cleanup(srv.Close)
	return &Client{
		server:       strings.TrimPrefix(srv.URL, "https://"),
		twfID:        "twf",
		csrfCode:     "csrf",
		httpClient:   srv.Client(),
		lifecycleCtx: context.Background(),
	}, srv
}

func TestChangePasswordPostsFormAndAcceptsSuccess(t *testing.T) {
	var gotPath, gotUser, gotCookie, gotOld, gotNew, gotCSRF string
	client, _ := newPasswordChangeClient(t, func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		gotUser = r.Header.Get("User-Agent")
		gotCookie = r.Header.Get("Cookie")
		_ = r.ParseForm()
		gotOld = r.Form.Get("pripsw")
		gotNew = r.Form.Get("newpsw")
		gotCSRF = r.Form.Get("svpn_req_randcode")
		_, _ = w.Write([]byte(`<Auth><ErrorCode>1</ErrorCode><PswMask>xxxx</PswMask></Auth>`))
	})
	if err := client.ChangePassword("old", "new"); err != nil {
		t.Fatalf("ChangePassword: %v", err)
	}
	if gotPath != "/por/changepwd.csp" || gotUser != "EasyConnect_windows" || gotCookie != "TWFID=twf" {
		t.Fatalf("path=%q ua=%q cookie=%q", gotPath, gotUser, gotCookie)
	}
	if gotOld != "old" || gotNew != "new" || gotCSRF != "csrf" {
		t.Fatalf("old=%q new=%q csrf=%q", gotOld, gotNew, gotCSRF)
	}
	if client.password != "new" {
		t.Fatalf("client password not updated: %q", client.password)
	}
}

func TestChangePasswordFallsBackToGet(t *testing.T) {
	client, _ := newPasswordChangeClient(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if r.URL.Query().Get("pripsw") != "old" || r.URL.Query().Get("newpsw") != "new" {
			t.Fatalf("query = %s", r.URL.RawQuery)
		}
		_, _ = w.Write([]byte(`<Auth><ErrorCode>1</ErrorCode></Auth>`))
	})
	if err := client.ChangePassword("old", "new"); err != nil {
		t.Fatalf("ChangePassword: %v", err)
	}
}

func TestChangePasswordReturnsGatewayMessage(t *testing.T) {
	client, _ := newPasswordChangeClient(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`<Auth><ErrorCode>3</ErrorCode><Message>old password incorrect</Message></Auth>`))
	})
	err := client.ChangePassword("wrong", "new")
	if err == nil {
		t.Fatal("expected an error")
	}
	if !strings.Contains(err.Error(), "old password incorrect") || !strings.Contains(err.Error(), "3") {
		t.Fatalf("error = %v", err)
	}
}

func TestParsePasswordNotice(t *testing.T) {
	body := `<Auth><Result>1</Result><pwpErrorCode>2</pwpErrorCode><pwdRemaintm>0</pwdRemaintm><pwdMinLen>8</pwdMinLen></Auth>`
	n := parsePasswordNotice(body)
	if n == nil || n.Code != "2" || n.Remaining != "0" || n.MinLen != "8" {
		t.Fatalf("notice = %+v", n)
	}
	if !n.Required() {
		t.Fatal("notice must require a change")
	}
	if parsePasswordNotice(`<Auth><Result>1</Result><pwpErrorCode>0</pwpErrorCode></Auth>`) != nil {
		t.Fatal("pwp 0 is not a notice")
	}
}
