package easyconnect

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"runtime"
	"runtime/debug"
	"strconv"
	"strings"
	"time"

	"github.com/mythologyli/zju-connect/client/authchallenge"
	"github.com/mythologyli/zju-connect/log"
	"github.com/pquerna/otp/totp"
	utls "github.com/refraction-networking/utls"
)

var errSMSRequired = errors.New("SMS code required")
var errTOTPRequired = errors.New("TOTP required")
var errCertRequired = errors.New("cert required")
var errNotFound = errors.New("not found")

// LoginError is a structured rejection from the gateway's login endpoint.
// ErrorCode values observed in the field include 20004 (invalid credentials)
// and 20007 (account disabled).
type LoginError struct {
	Result    string `xml:"Result"`
	ErrorCode string `xml:"ErrorCode"`
	Note      string `xml:"Note"`
	Message   string `xml:"Message"`
	ErrorMsg  string `xml:"ErrorMsg"`
}

// PasswordNoticeError means the gateway accepted the password but redirected
// the login to its profile/password page (perinfo.csp) instead of completing
// the session. Sangfor M7.6.8R2 does this with <Result>0</Result> and a
// "password auth success" message when the account must update or confirm its
// password (pwpErrorCode 2), or for a cert profile redirect (16, which callers
// treat as success). Without this, the client reports a bogus login failure.
type PasswordNoticeError struct {
	Code      string
	Location  string
	Remaining string
	MinLen    string
}

func (e *PasswordNoticeError) Error() string {
	msg := "login accepted, but the gateway requires a password/profile step"
	if e.Code != "" {
		msg += " (pwp code " + e.Code + ")"
	}
	if e.Location != "" {
		msg += " at " + e.Location
	}
	return msg
}

var (
	pwpCodeRe      = regexp.MustCompile(`<pwpErrorCode>(\d+)</pwpErrorCode>`)
	noteLocationRe = regexp.MustCompile(`(?s)<Note><!\[CDATA\[(.*?)\]\]></Note>`)
	pwdRemainRe    = regexp.MustCompile(`(?i)<pwdRemaintm>(.*?)</pwdRemaintm>`)
	pwdMinLenRe    = regexp.MustCompile(`(?i)<pwdMinLen>(.*?)</pwdMinLen>`)
)

// PasswordNotice is the password-policy/expiry signal a gateway can include in
// an otherwise successful login. Sangfor's own client opens its password-change
// screen when ErrorCode=1 and pwpErrorCode is non-zero; the tunnel itself is
// usually up, but the account must update the password.
type PasswordNotice struct {
	Code      string // pwpErrorCode bitmask (1 min length, 8 no username, ...)
	Remaining string // pwdRemaintm: remaining validity, as reported by the gateway
	MinLen    string
}

// Required reports whether the notice asks for a password change. The
// pwpErrorCode is the signal Sangfor's client uses; pwdRemaintm alone is
// informational (a normal login can report the remaining validity).
func (n *PasswordNotice) Required() bool {
	if n == nil {
		return false
	}
	code := strings.TrimSpace(n.Code)
	return code != "" && code != "0"
}

func (n *PasswordNotice) String() string {
	if n == nil {
		return ""
	}
	return "pwp=" + n.Code + " remaining=" + n.Remaining + " minlen=" + n.MinLen
}

// parsePasswordNotice extracts the notice from an Auth response. A pwp code of
// 0 and no remaining time means nothing to do.
func parsePasswordNotice(body string) *PasswordNotice {
	notice := &PasswordNotice{}
	if m := pwpCodeRe.FindStringSubmatch(body); m != nil {
		notice.Code = m[1]
	}
	if m := pwdRemainRe.FindStringSubmatch(body); m != nil {
		notice.Remaining = strings.TrimSpace(m[1])
	}
	if m := pwdMinLenRe.FindStringSubmatch(body); m != nil {
		notice.MinLen = strings.TrimSpace(m[1])
	}
	if !notice.Required() {
		return nil
	}
	return notice
}

// PasswordNotice returns the notice from the last successful login, or nil.
func (c *Client) PasswordNotice() *PasswordNotice { return c.passwordNotice }

// parseLoginNotice detects the advisory-success response shape: the message
// says authentication succeeded and a TwfID is present, but Result is 0 and a
// pwpErrorCode marks a profile/password action.
func parseLoginNotice(response string) *PasswordNoticeError {
	lower := strings.ToLower(response)
	if !strings.Contains(lower, "password auth success") && !strings.Contains(lower, "login successfully") {
		return nil
	}
	if !strings.Contains(response, "<TwfID>") {
		return nil
	}
	code := ""
	if m := pwpCodeRe.FindStringSubmatch(response); m != nil {
		code = m[1]
	}
	if code == "" || code == "0" {
		return nil
	}
	location := ""
	if m := noteLocationRe.FindStringSubmatch(response); m != nil {
		location = strings.TrimSpace(m[1])
	}
	return &PasswordNoticeError{Code: code, Location: location}
}

func (e *LoginError) Error() string {
	message := firstNonEmpty(e.Note, e.ErrorMsg, e.Message)
	if message == "" {
		message = "gateway rejected the login"
	}
	if e.ErrorCode != "" {
		return fmt.Sprintf("login failed: %s (gateway error %s)", message, e.ErrorCode)
	}
	return "login failed: " + message
}

func parseLoginError(body string) *LoginError {
	var reply LoginError
	if err := xml.Unmarshal([]byte(body), &reply); err != nil {
		return nil
	}
	if reply.ErrorCode == "" && reply.Note == "" && reply.Message == "" && reply.ErrorMsg == "" {
		return nil
	}
	return &reply
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if value = strings.TrimSpace(value); value != "" {
			return value
		}
	}
	return ""
}

func (c *Client) requestTwfID(graphCodeFile string) error {
	err := c.loginAuthAndPsw(graphCodeFile)
	if err != nil {
		if errors.Is(err, errSMSRequired) {
			err = c.loginSMS()
			if err != nil {
				return err
			}
		} else if errors.Is(err, errTOTPRequired) {
			err = c.loginTOTP()
			if err != nil {
				return err
			}
		} else if errors.Is(err, errCertRequired) {
			err = c.loginCert()
			if err != nil {
				return err
			}
		} else {
			return err
		}
	}

	return nil
}

func (c *Client) loginAuthAndPsw(graphCodeFile string) error {
	// First we request the TwfID from server
	addr := "https://" + c.server + "/por/login_auth.csp?apiversion=1"
	log.Printf("Request: %s", addr)

	req, err := http.NewRequestWithContext(c.lifecycleCtx, http.MethodGet, addr, nil)
	if err != nil {
		return err
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		debug.PrintStack()
		return err
	}

	defer func(Body io.ReadCloser) {
		_ = Body.Close()
	}(resp.Body)

	var buf bytes.Buffer
	_, err = io.Copy(&buf, resp.Body)
	if err != nil {
		return err
	}

	log.DebugPrintln("Response:", buf.String())

	vpnMatch := regexp.MustCompile(`<VPNVERSION>(.*)</VPNVERSION>`).FindSubmatch(buf.Bytes())
	if vpnMatch != nil {
		log.Printf("VPN server version: %s", string(vpnMatch[1]))
	}

	c.twfID = string(regexp.MustCompile(`<TwfID>(.*)</TwfID>`).FindSubmatch(buf.Bytes())[1])
	log.Printf("TWFID: %s", c.twfID)

	rsaKey := string(regexp.MustCompile(`<RSA_ENCRYPT_KEY>(.*)</RSA_ENCRYPT_KEY>`).FindSubmatch(buf.Bytes())[1])
	log.Printf("RSA key: %s", rsaKey)

	rsaExpMatch := regexp.MustCompile(`<RSA_ENCRYPT_EXP>(.*)</RSA_ENCRYPT_EXP>`).FindSubmatch(buf.Bytes())
	rsaExp := ""
	if rsaExpMatch != nil {
		rsaExp = string(rsaExpMatch[1])
	} else {
		log.Printf("Warning: No RSA_ENCRYPT_EXP, using default")
		rsaExp = "65537"
	}
	log.Printf("RSA exp: %s", rsaExp)

	csrfMatch := regexp.MustCompile(`<CSRF_RAND_CODE>(.*)</CSRF_RAND_CODE>`).FindSubmatch(buf.Bytes())
	csrfCode := ""
	password := c.password
	if csrfMatch != nil {
		csrfCode = string(csrfMatch[1])
		c.csrfCode = csrfCode
		log.Printf("CSRF Code: %s", csrfCode)
		password += "_" + csrfCode
	} else {
		log.Printf("Warning: No CSRF rand code")
	}

	pubKey := rsa.PublicKey{}
	pubKey.E, _ = strconv.Atoi(rsaExp)
	modulus := big.Int{}
	modulus.SetString(rsaKey, 16)
	pubKey.N = &modulus

	encryptedPassword, err := rsa.EncryptPKCS1v15(rand.Reader, &pubKey, []byte(password))
	if err != nil {
		return err
	}
	encryptedPasswordHex := hex.EncodeToString(encryptedPassword)

	rndImgMatch := regexp.MustCompile(`<RndImg>(.*)</RndImg>`).FindSubmatch(buf.Bytes())[1]
	rndImg := "0"
	if rndImgMatch != nil {
		rndImg = string(rndImgMatch)
	}

	randCode := ""
	if rndImg == "1" {
		addr = "https://" + c.server + "/por/rand_code.csp?apiversion=1"
		log.Printf("Request: %s", addr)
		req, err := http.NewRequestWithContext(c.lifecycleCtx, http.MethodGet, addr, nil)
		if err != nil {
			return err
		}
		req.Header.Set("Cookie", "TWFID="+c.twfID)
		req.Header.Set("User-Agent", "EasyConnect_windows")

		resp, err = c.httpClient.Do(req)
		if err != nil {
			return err
		}
		captchaImage, readErr := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if readErr != nil {
			return readErr
		}

		challenge := authchallenge.TextCaptchaChallenge{
			Image:      captchaImage,
			OutputPath: graphCodeFile,
			Message:    "Please enter rand code:",
		}
		captchaResponse, err := c.challengeHandler.HandleTextCaptcha(challenge)
		if err != nil {
			return fmt.Errorf("complete EasyConnect captcha challenge: %w", err)
		}
		if err := challenge.Validate(captchaResponse); err != nil {
			return fmt.Errorf("invalid EasyConnect captcha response: %w", err)
		}
		randCode = captchaResponse.Code
	}

	addr = "https://" + c.server + "/por/login_psw.csp?anti_replay=1&encrypt=1&type=cs"
	log.Printf("Request: %s", addr)

	form := url.Values{
		"svpn_rand_code":    {randCode},
		"mitm":              {""},
		"svpn_req_randcode": {csrfCode},
		"svpn_name":         {c.username},
		"svpn_password":     {encryptedPasswordHex},
	}

	req, err = http.NewRequestWithContext(c.lifecycleCtx, http.MethodPost, addr, strings.NewReader(form.Encode()))
	if err != nil {
		return err
	}
	req.Header.Set("Cookie", "TWFID="+c.twfID)
	req.Header.Set("User-Agent", "EasyConnect_windows")

	resp, err = c.httpClient.Do(req)
	if err != nil {
		return err
	}

	buf.Reset()
	_, err = io.Copy(&buf, resp.Body)
	if err != nil {
		return err
	}
	defer func(Body io.ReadCloser) {
		_ = Body.Close()
	}(resp.Body)

	if strings.Contains(buf.String(), "<NextService>auth/sms</NextService>") || strings.Contains(buf.String(), "<NextAuth>2</NextAuth>") {
		log.Print("SMS code required")

		return errSMSRequired
	}

	if strings.Contains(buf.String(), "<NextService>auth/token</NextService>") || strings.Contains(buf.String(), "<NextAuth>7</NextAuth>") {
		log.Print("TOTP required")

		return errTOTPRequired
	}

	if strings.Contains(buf.String(), "<NextAuth>0</NextAuth>") {
		log.Print("Cert required")

		return errCertRequired
	}

	if strings.Contains(buf.String(), "<NextAuth>-1</NextAuth>") || !strings.Contains(buf.String(), "<NextAuth>") {
		log.Print("No NextAuth found")
	} else {
		return errors.New("Not implemented auth: " + buf.String())
	}

	response := buf.String()
	if !strings.Contains(response, "<Result>1</Result>") {
		// M7.6.8R2 can return Result=0 together with "password auth success"
		// and a pwpErrorCode: authentication worked, but the gateway wants a
		// profile/password step. Keep the TWFID so the message points at the
		// right session, and do not disguise it as bad credentials.
		if notice := parseLoginNotice(response); notice != nil {
			if twfIDMatch := regexp.MustCompile(`<TwfID>(.*)</TwfID>`).FindSubmatch(buf.Bytes()); twfIDMatch != nil {
				c.twfID = string(twfIDMatch[1])
				log.Printf("Update TWFID: %s", c.twfID)
			}
			if parsed := parsePasswordNotice(response); parsed != nil {
				notice.Remaining = parsed.Remaining
				notice.MinLen = parsed.MinLen
			}
			if notice.Code == "16" {
				log.Printf("Login succeeded (pwpErrorCode=16 profile redirect ignored)")
				return nil
			}
			log.Printf("Login needs user action: %s", notice)
			return notice
		}
		// Keep the raw XML in the log for diagnostics, but never put it in the
		// user-facing error: gateways may return a large HTML/XML body.
		log.Printf("Login failed: %s", response)
		if loginErr := parseLoginError(response); loginErr != nil {
			return loginErr
		}
		return errors.New("login failed: gateway returned an unrecognized response")
	}

	twfIDMatch := regexp.MustCompile(`<TwfID>(.*)</TwfID>`).FindSubmatch(buf.Bytes())
	if twfIDMatch != nil {
		c.twfID = string(twfIDMatch[1])
		log.Printf("Update TWFID: %s", c.twfID)
	}

	log.Printf("TWFID has been authorized")

	if notice := parsePasswordNotice(response); notice != nil {
		c.passwordNotice = notice
		log.Printf("Password action required: %s", notice)
	} else {
		c.passwordNotice = nil
	}

	return nil
}

func (c *Client) loginSMS() error {
	addr := "https://" + c.server + "/por/login_sms.csp?apiversion=1"
	log.Printf("SMS request: %s", addr)
	req, err := http.NewRequestWithContext(c.lifecycleCtx, http.MethodPost, addr, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Cookie", "TWFID="+c.twfID)
	req.Header.Set("User-Agent", "EasyConnect_windows")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return err
	}

	var buf bytes.Buffer
	buf.Reset()
	_, err = io.Copy(&buf, resp.Body)
	if err != nil {
		return err
	}
	defer func(Body io.ReadCloser) {
		_ = Body.Close()
	}(resp.Body)

	log.DebugPrintf("SMS request response: %s", buf.String())

	if !strings.Contains(buf.String(), "验证码已发送到您的手机") && !strings.Contains(buf.String(), "请输入验证码：") && !strings.Contains(buf.String(), "<USER_PHONE>") {
		return errors.New("unexpected SMS response: " + buf.String())
	}

	log.Printf("SMS code is sent or still valid")

	codeResponse, err := c.challengeHandler.HandleCodeChallenge(authchallenge.CodeChallenge{
		Kind:    authchallenge.CodeSMS,
		Message: "Please enter your SMS code:",
	})
	if err != nil {
		return fmt.Errorf("complete EasyConnect SMS challenge: %w", err)
	}
	addr = "https://" + c.server + "/por/login_sms1.csp?apiversion=1"
	log.Printf("SMS Request: %s", addr)
	form := url.Values{
		"svpn_inputsms": {codeResponse.Code},
	}

	req, err = http.NewRequestWithContext(c.lifecycleCtx, http.MethodPost, addr, strings.NewReader(form.Encode()))
	if err != nil {
		return err
	}
	req.Header.Set("Cookie", "TWFID="+c.twfID)
	req.Header.Set("User-Agent", "EasyConnect_windows")

	resp, err = c.httpClient.Do(req)
	if err != nil {
		return err
	}

	buf.Reset()
	_, err = io.Copy(&buf, resp.Body)
	if err != nil {
		return err
	}
	defer func(Body io.ReadCloser) {
		_ = Body.Close()
	}(resp.Body)

	log.DebugPrintf("SMS verification response: %s", buf.String())

	if !strings.Contains(buf.String(), "Auth sms suc") && !strings.Contains(buf.String(), "欢迎访问") {
		debug.PrintStack()
		return errors.New("SMS code verification failed: " + buf.String())
	}

	twfIDMatch := regexp.MustCompile(`<TwfID>(.*)</TwfID>`).FindSubmatch(buf.Bytes())
	if twfIDMatch != nil {
		c.twfID = string(twfIDMatch[1])
		log.Printf("Update TWFID: %s", c.twfID)
	}
	log.Print("SMS code verification success")

	return nil
}

func (c *Client) loginTOTP() error {
	var totpCode string
	var err error
	if c.totpSecret == "" {
		challenge := authchallenge.CodeChallenge{
			Kind:    authchallenge.CodeTOTP,
			Message: "Please enter your TOTP code:",
		}
		var response authchallenge.CodeResponse
		response, err = c.challengeHandler.HandleCodeChallenge(challenge)
		totpCode = response.Code
	} else {
		totpCode, err = totp.GenerateCode(c.totpSecret, time.Now())
		log.Println("Generated TOTP code")
	}
	if err != nil {
		return err
	}

	addr := "https://" + c.server + "/por/login_token.csp"
	log.Printf("TOTP Request: %s", addr)
	form := url.Values{
		"svpn_inputtoken": {totpCode},
	}
	req, err := http.NewRequestWithContext(c.lifecycleCtx, http.MethodPost, addr, strings.NewReader(form.Encode()))
	if err != nil {
		return err
	}
	req.Header.Set("Cookie", "TWFID="+c.twfID)
	req.Header.Set("User-Agent", "EasyConnect_windows")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return err
	}

	var buf bytes.Buffer
	buf.Reset()
	_, err = io.Copy(&buf, resp.Body)
	if err != nil {
		return err
	}
	defer func(Body io.ReadCloser) {
		_ = Body.Close()
	}(resp.Body)

	if !strings.Contains(buf.String(), "Totp auth succ") {
		debug.PrintStack()
		return errors.New("TOTP verification failed: " + buf.String())
	}

	c.twfID = string(regexp.MustCompile(`<TwfID>(.*)</TwfID>`).FindSubmatch(buf.Bytes())[1])
	log.Print("TOTP verification success")

	return nil
}

func (c *Client) loginCert() error {
	addr := "https://" + c.server + "/com/server.crt"
	log.Printf("Get server cert: %s", addr)
	req, err := http.NewRequestWithContext(c.lifecycleCtx, http.MethodPost, addr, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Cookie", "TWFID="+c.twfID)
	req.Header.Set("User-Agent", "EasyConnect_windows")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return err
	}

	var buf bytes.Buffer
	buf.Reset()
	_, err = io.Copy(&buf, resp.Body)
	if err != nil {
		return err
	}
	defer func(Body io.ReadCloser) {
		_ = Body.Close()
	}(resp.Body)

	caCertPool := x509.NewCertPool()
	ok := caCertPool.AppendCertsFromPEM(buf.Bytes())
	if !ok {
		return errors.New("failed to parse server certificate")
	}

	pinCfg := c.tlsConfig.Clone()
	pinCfg.Renegotiation = tls.RenegotiateOnceAsClient
	pinCfg.Certificates = []tls.Certificate{c.tlsCert}
	if !pinCfg.InsecureSkipVerify {
		pinCfg.RootCAs = caCertPool
	}
	c.setHTTPTransport(pinCfg)

	addr = "https://" + c.server + "/por/login_cert.csp?anti_replay=1&encrypt=1&type=cs"
	log.Printf("Cert Request: %s", addr)
	req, err = http.NewRequestWithContext(c.lifecycleCtx, http.MethodPost, addr, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Cookie", "TWFID="+c.twfID)
	req.Header.Set("User-Agent", "EasyConnect_windows")

	resp, err = c.httpClient.Do(req)
	if err != nil {
		return err
	}

	buf.Reset()
	_, err = io.Copy(&buf, resp.Body)
	if err != nil {
		return err
	}
	defer func(Body io.ReadCloser) {
		_ = Body.Close()
	}(resp.Body)

	response := buf.String()
	certSuccess := strings.Contains(response, "<Result>1</Result>") ||
		strings.Contains(response, "Login successfully") ||
		strings.Contains(response, "Auth cert suc")
	if !certSuccess {
		debug.PrintStack()
		return errors.New("Cert verification failed: " + response)
	}

	twfIDMatch := regexp.MustCompile(`<TwfID>(.*)</TwfID>`).FindSubmatch(buf.Bytes())
	if twfIDMatch != nil {
		c.twfID = string(twfIDMatch[1])
		log.Printf("Update TWFID: %s", c.twfID)
	}

	if strings.Contains(response, "<pwpErrorCode>16</pwpErrorCode>") {
		log.Print("Cert verification success (server returned pwpErrorCode=16, profile redirect ignored)")
	} else {
		log.Print("Cert verification success")
	}

	return nil
}

func (c *Client) requestConfig() (string, error) {
	addr := "https://" + c.server + "/por/conf.csp"
	log.Printf("Request: %s", addr)

	req, err := http.NewRequestWithContext(c.lifecycleCtx, http.MethodGet, addr, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("Cookie", "TWFID="+c.twfID)

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return "", err
	}

	var buf bytes.Buffer
	_, err = io.Copy(&buf, resp.Body)
	if err != nil {
		return "", err
	}
	defer func(Body io.ReadCloser) {
		_ = Body.Close()
	}(resp.Body)

	return buf.String(), nil
}

// requestUpdateSession pings /por/update_session.csp to keep the server-side
// session alive. The official EasyConnect client calls this periodically;
// without it, sangfor servers with strict idle policies (e.g. HUST) close
// the session, which the tunnel layer surfaces as a "broken pipe" →
// "unexpected handshake reply" kick cascade.
func (c *Client) requestUpdateSession(ctx context.Context) error {
	u := url.URL{
		Scheme: "https",
		Host:   c.server,
		Path:   "/por/update_session.csp",
	}
	q := url.Values{}
	q.Set("twfid", c.twfID)
	q.Set("apiversion", "1")
	u.RawQuery = q.Encode()

	req, err := http.NewRequestWithContext(ctx, "GET", u.String(), nil)
	if err != nil {
		return err
	}
	req.Header.Set("Cookie", "TWFID="+c.twfID)
	req.Header.Set("User-Agent", "EasyConnect_Linux_Ubuntu")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer func(Body io.ReadCloser) {
		_ = Body.Close()
	}(resp.Body)

	if resp.StatusCode != http.StatusOK {
		if resp.StatusCode == http.StatusNotFound {
			return errNotFound
		}
		return fmt.Errorf("update_session: unexpected status %d", resp.StatusCode)
	}

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return err
	}

	// Successful body looks like:
	//   <Auth><Message>success</Message><ErrorCode>1</ErrorCode><TwfID>...</TwfID></Auth>
	var reply struct {
		Message   string `xml:"Message"`
		ErrorCode string `xml:"ErrorCode"`
	}
	if err := xml.Unmarshal(body, &reply); err != nil {
		return fmt.Errorf("update_session: parse reply: %w", err)
	}
	if reply.Message != "success" || reply.ErrorCode != "1" {
		return fmt.Errorf("update_session: unexpected reply message=%q error_code=%q", reply.Message, reply.ErrorCode)
	}
	return nil
}

func (c *Client) requestResources() (string, error) {
	addr := "https://" + c.server + "/por/rclist.csp"
	log.Printf("Request: %s", addr)

	req, err := http.NewRequestWithContext(c.lifecycleCtx, http.MethodGet, addr, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("Cookie", "TWFID="+c.twfID)

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return "", err
	}

	var buf bytes.Buffer
	_, err = io.Copy(&buf, resp.Body)
	if err != nil {
		return "", err
	}
	defer func(Body io.ReadCloser) {
		_ = Body.Close()
	}(resp.Body)

	return buf.String(), nil
}

func (c *Client) requestToken() error {
	ctx, cancel := c.rawRequestContext()
	defer cancel()
	dialConn, err := c.dialContext(ctx, "tcp", c.server)
	if err != nil {
		return err
	}
	defer func(dialConn net.Conn) {
		_ = dialConn.Close()
	}(dialConn)
	tlsCfg := c.tlsConfig.Clone()
	conn := utls.UClient(dialConn, &utls.Config{
		InsecureSkipVerify: tlsCfg.InsecureSkipVerify,
		RootCAs:            tlsCfg.RootCAs,
		ServerName:         tlsCfg.ServerName,
		KeyLogWriter:       c.tlsKeyLogWriter,
	}, utls.HelloGolang)
	defer func(conn *utls.UConn) {
		_ = conn.Close()
	}(conn)
	clearDeadline, err := armConnectionContext(ctx, conn)
	if err != nil {
		return err
	}
	defer clearDeadline()
	if err := conn.HandshakeContext(ctx); err != nil {
		return err
	}

	// When establish an HTTPS connection to server and send a valid request with TWFID to it
	// The **TLS ServerHello SessionId** is the first part of token
	log.Printf("ECAgent request: /por/conf.csp & /por/rclist.csp")
	_, err = io.WriteString(
		conn,
		"GET /por/conf.csp HTTP/1.1\r\nHost: "+c.server+
			"\r\nCookie: TWFID="+c.twfID+
			"\r\n\r\nGET /por/rclist.csp HTTP/1.1\r\nHost: "+c.server+
			"\r\nCookie: TWFID="+c.twfID+"\r\n\r\n",
	)
	if err != nil {
		return err
	}

	sessionID := hex.EncodeToString(conn.HandshakeState.ServerHello.SessionId)
	log.Printf("Server session ID: %s", sessionID)

	buf := make([]byte, 8)
	n, err := conn.Read(buf)
	if n == 0 || err != nil {
		return fmt.Errorf("ECAgent request invalid: read %d bytes: %w", n, err)
	}

	c.token = (*[48]byte)([]byte(sessionID[:31] + "\x00" + c.twfID))

	log.Printf("Token: %s", hex.EncodeToString(c.token[:]))

	return nil
}

func (c *Client) requestIP() error {
	ctx, cancel := c.rawRequestContext()
	defer cancel()
	conn, err := c.tlsConn(ctx, "L3IP")
	if err != nil {
		return err
	}
	succeeded := false
	defer func() {
		if !succeeded {
			_ = conn.Close()
		}
	}()
	clearDeadline, err := armConnectionContext(ctx, conn)
	if err != nil {
		return err
	}
	defer clearDeadline()

	// Request IP Packet
	message := []byte{0x00, 0x00, 0x00, 0x00}
	message = append(message, c.token[:]...)
	message = append(message, []byte{0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff}...)

	n, err := conn.Write(message)
	if err != nil {
		return err
	}

	log.DebugPrintf("Request IP: wrote %d bytes", n)
	log.DebugDumpHex(message[:n])

	reply := make([]byte, 0x80)
	n, err = conn.Read(reply)
	if err != nil {
		return err
	}

	log.DebugPrintf("Request IP: read %d bytes", n)
	log.DebugDumpHex(reply[:n])

	if reply[0] != 0x00 {
		return errors.New("unexpected request IP reply")
	}

	c.ip = reply[4:8]
	c.ipReverse = []byte{c.ip[3], c.ip[2], c.ip[1], c.ip[0]}
	if c.underlayDialer != nil {
		c.underlayDialer.ExcludeIP(c.ip)
	}

	log.Printf("Client IP: %s", c.ip.String())

	// Request IP conn CAN NOT be closed, otherwise tx/rx handshake will fail
	c.setRequestIPConn(conn)
	succeeded = true

	return nil
}

func (c *Client) setRequestIPConn(conn net.Conn) {
	c.requestIPConnMu.Lock()
	if c.requestIPConn != nil {
		_ = c.requestIPConn.Close()
	}
	c.requestIPConn = conn
	c.requestIPConnMu.Unlock()

	c.requestIPKeepAlive.Do(func() {
		go c.requestIPKeepAliveLoop()
	})
}

func (c *Client) requestIPKeepAliveLoop() {
	ticker := time.NewTicker(10 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-c.lifecycleCtx.Done():
			return
		case <-ticker.C:
			c.requestIPConnMu.Lock()
			conn := c.requestIPConn
			c.requestIPConnMu.Unlock()
			runtime.KeepAlive(conn)
		}
	}
}

// ErrLogoutUnsupported is returned when the gateway does not implement the
// logout endpoint. Callers should treat it as a successful best-effort logout.
var ErrLogoutUnsupported = errors.New("gateway does not support logout")

// Logout asks the gateway to invalidate the current TWFID session. It is
// best-effort: some gateway versions return 404 or an HTML page, so callers
// should not treat failure as fatal. The HTTP client dials the gateway through
// the underlay dialer, so this still works after the tunnel is torn down.
func (c *Client) Logout(ctx context.Context) error {
	if c == nil || strings.TrimSpace(c.twfID) == "" {
		return nil
	}
	u := url.URL{
		Scheme: "https",
		Host:   c.server,
		Path:   "/por/logout.csp",
	}
	q := url.Values{}
	q.Set("twfid", c.twfID)
	q.Set("apiversion", "1")
	u.RawQuery = q.Encode()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return err
	}
	req.Header.Set("Cookie", "TWFID="+c.twfID)
	req.Header.Set("User-Agent", "EasyConnect_Linux_Ubuntu")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer func(Body io.ReadCloser) {
		_ = Body.Close()
	}(resp.Body)
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))

	if resp.StatusCode == http.StatusNotFound {
		return ErrLogoutUnsupported
	}
	if resp.StatusCode >= 400 {
		return fmt.Errorf("logout: unexpected status %d", resp.StatusCode)
	}
	return nil
}
