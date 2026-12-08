package easyconnect

import (
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/mythologyli/zju-connect/log"
)

// PasswordChangeError is a structured rejection from /por/changepwd.csp.
type PasswordChangeError struct {
	Code    string
	Message string
}

func (e *PasswordChangeError) Error() string {
	msg := strings.TrimSpace(e.Message)
	if msg == "" {
		msg = "gateway rejected the password change"
	}
	if e.Code != "" {
		return fmt.Sprintf("%s (gateway error %s)", msg, e.Code)
	}
	return msg
}

type passwordChangeReply struct {
	XMLName   xml.Name `xml:"Auth"`
	Result    string   `xml:"Result"`
	ErrorCode string   `xml:"ErrorCode"`
	Message   string   `xml:"Message"`
	ErrorMsg  string   `xml:"ErrorMsg"`
	Note      string   `xml:"Note"`
}

// ChangePassword updates the account password through the same authenticated
// session as the login. Sangfor's own client posts pripsw/newpsw (the fields
// are plain form values; the transport is TLS), with the TWFID cookie and the
// CSRF random code from the login page.
//
// The client keeps the new password so a later reconnect in the same process
// does not reuse the old one.
func (c *Client) ChangePassword(oldPassword, newPassword string) error {
	if oldPassword == "" || newPassword == "" {
		return errors.New("old and new password are required")
	}
	if strings.TrimSpace(c.twfID) == "" {
		return errors.New("change password: not logged in")
	}
	values := url.Values{"pripsw": {oldPassword}, "newpsw": {newPassword}}
	if strings.TrimSpace(c.csrfCode) != "" {
		values.Set("svpn_req_randcode", c.csrfCode)
	}

	ctx := c.lifecycleCtx
	if ctx == nil {
		ctx = context.Background()
	}
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()

	addr := "https://" + c.server + "/por/changepwd.csp?cknote=0"
	body, status, err := c.changePasswordRequest(ctx, http.MethodPost, addr, values)
	if err != nil {
		return err
	}
	if status == http.StatusNotFound || status == http.StatusMethodNotAllowed {
		// Older gateways expose the endpoint as GET with query parameters.
		body, status, err = c.changePasswordRequest(ctx, http.MethodGet, addr+"&"+values.Encode(), nil)
		if err != nil {
			return err
		}
	}
	if status < 200 || status >= 300 {
		return fmt.Errorf("change password: HTTP %d: %s", status, strings.TrimSpace(string(body)))
	}

	var reply passwordChangeReply
	if err := xml.Unmarshal(body, &reply); err != nil {
		return fmt.Errorf("change password: unrecognized gateway response: %s", strings.TrimSpace(string(body)))
	}
	code := strings.TrimSpace(reply.ErrorCode)
	if code == "" {
		code = strings.TrimSpace(reply.Result)
	}
	if code != "1" && code != "0" {
		return &PasswordChangeError{
			Code:    code,
			Message: firstNonEmpty(reply.Note, reply.ErrorMsg, reply.Message),
		}
	}

	c.password = newPassword
	c.passwordNotice = nil
	log.Printf("Password changed successfully")
	return nil
}

func (c *Client) changePasswordRequest(ctx context.Context, method, addr string, values url.Values) ([]byte, int, error) {
	var reader io.Reader
	if values != nil {
		reader = strings.NewReader(values.Encode())
	}
	req, err := http.NewRequestWithContext(ctx, method, addr, reader)
	if err != nil {
		return nil, 0, err
	}
	if method == http.MethodPost {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	req.Header.Set("Cookie", "TWFID="+c.twfID)
	req.Header.Set("User-Agent", "EasyConnect_windows")
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, resp.StatusCode, err
	}
	return body, resp.StatusCode, nil
}
