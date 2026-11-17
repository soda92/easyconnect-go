package easyconnect

import (
	"errors"
	"testing"
)

func TestDegradedHandlerReceivesReports(t *testing.T) {
	client := &Client{}
	type report struct {
		kind  string
		count int
		err   error
	}
	var got []report
	client.SetDegradedHandler(func(kind string, err error, count int) {
		got = append(got, report{kind: kind, count: count, err: err})
	})

	client.reportDegraded("keepalive", errors.New("update_session failed"), 2)
	client.reportDegraded("l3-read", errors.New("stream reset"), 1)
	client.reportDegraded("l3-read", nil, 0)

	if len(got) != 3 {
		t.Fatalf("expected 3 reports, got %d", len(got))
	}
	if got[0].kind != "keepalive" || got[0].count != 2 {
		t.Fatalf("unexpected first report: %+v", got[0])
	}
	if got[2].count != 0 || got[2].err != nil {
		t.Fatalf("recovery report should have count 0 and nil error: %+v", got[2])
	}
}

func TestDegradedWithoutHandlerDoesNotPanic(t *testing.T) {
	client := &Client{}
	client.reportDegraded("keepalive", errors.New("x"), 2)
}
