package easyconnect

import (
	"strings"
	"testing"
)

const pwpNoticeBody = `<?xml version="1.0" encoding="utf-8"?>
<Auth>
<Message><![CDATA[password auth success]]></Message>
<Result>0</Result>
<TwfID>b3802af1c775a034</TwfID>
<pwpErrorCode>2</pwpErrorCode>
<ErrorCode>1</ErrorCode>
<Note><![CDATA[Location=https://111.198.25.1:4433/por/perinfo.csp?pwp_errorcode=2]]></Note>
<CurAuth>1</CurAuth>
</Auth>`

func TestParseLoginNoticePasswordStep(t *testing.T) {
	n := parseLoginNotice(pwpNoticeBody)
	if n == nil {
		t.Fatal("expected a password notice")
	}
	if n.Code != "2" || !strings.Contains(n.Location, "pwp_errorcode=2") {
		t.Fatalf("unexpected notice: %+v", n)
	}
}

func TestParseLoginNoticeIgnoresCredentialFailure(t *testing.T) {
	body := `<Auth><Note><![CDATA[Invalid username or password!]]></Note><ErrorCode>20004</ErrorCode><Result>0</Result></Auth>`
	if n := parseLoginNotice(body); n != nil {
		t.Fatalf("credential failure treated as a notice: %+v", n)
	}
}

func TestParseLoginNoticeRequiresPWPCode(t *testing.T) {
	body := `<Auth><Message><![CDATA[password auth success]]></Message><Result>0</Result><TwfID>abc</TwfID><pwpErrorCode>0</pwpErrorCode></Auth>`
	if n := parseLoginNotice(body); n != nil {
		t.Fatalf("pwp 0 must not be a notice: %+v", n)
	}
}
