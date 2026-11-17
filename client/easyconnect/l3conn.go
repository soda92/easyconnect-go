package easyconnect

import (
	"errors"
	"io"
	"sync"

	"github.com/mythologyli/zju-connect/log"
)

const maxStreamRetries = 5

type L3Conn struct {
	easyConnectClient *Client

	sendConn     io.WriteCloser
	sendLock     sync.Mutex
	sendErrCount int

	recvConn     io.ReadCloser
	recvLock     sync.Mutex
	recvErrCount int
}

// Read forwards one packet from the receive stream, re-handshaking when the
// stream breaks. Re-handshake failures are reported to the client so callers
// can surface "connected but degraded" instead of waiting for app timeouts.
func (c *L3Conn) Read(p []byte) (n int, err error) {
	c.recvLock.Lock()
	defer c.recvLock.Unlock()
	for attempt := 0; ; attempt++ {
		n, err = c.recvConn.Read(p)
		if err == nil {
			if c.recvErrCount > 0 {
				c.recvErrCount = 0
				c.easyConnectClient.reportDegraded("l3-read", nil, 0)
			}
			return n, nil
		}

		// A SHUTDOWN means the server killed the session (often because the
		// account logged in elsewhere). Re-handshaking with the same token
		// cannot recover; surface it so the caller can do a full re-login.
		if errors.Is(err, ErrSangforShutdown) {
			return n, err
		}
		if attempt >= maxStreamRetries {
			return n, err
		}

		log.Printf("Error occurred while receiving, retrying: %v", err)

		// Do handshake again and create a new recvConn, then retry the read.
		_ = c.recvConn.Close()
		reconnErr := error(nil)
		c.recvConn, reconnErr = c.easyConnectClient.RecvConn()
		if reconnErr != nil {
			return n, reconnErr
		}
		c.recvErrCount++
		c.easyConnectClient.reportDegraded("l3-read", err, c.recvErrCount)
	}
}

// Write forwards one packet to the send stream. Unlike the historical
// implementation it retries the *same* payload after a re-handshake instead of
// returning (0, nil), which silently dropped writes.
func (c *L3Conn) Write(p []byte) (n int, err error) {
	c.sendLock.Lock()
	defer c.sendLock.Unlock()
	for attempt := 0; ; attempt++ {
		n, err = c.sendConn.Write(p)
		if err == nil {
			if c.sendErrCount > 0 {
				c.sendErrCount = 0
				c.easyConnectClient.reportDegraded("l3-write", nil, 0)
			}
			return n, nil
		}
		if errors.Is(err, ErrSangforShutdown) {
			return n, err
		}
		if attempt >= maxStreamRetries {
			return n, err
		}

		log.Printf("Error occurred while sending, retrying: %v", err)

		// Do handshake again and create a new sendConn, then retry the write.
		_ = c.sendConn.Close()
		reconnErr := error(nil)
		c.sendConn, reconnErr = c.easyConnectClient.SendConn()
		if reconnErr != nil {
			return n, reconnErr
		}
		c.sendErrCount++
		c.easyConnectClient.reportDegraded("l3-write", err, c.sendErrCount)
	}
}

func (c *L3Conn) Close() error {
	if c.sendConn != nil {
		_ = c.sendConn.Close()
	}
	if c.recvConn != nil {
		_ = c.recvConn.Close()
	}
	return nil
}

func (c *Client) NewL3Conn() (io.ReadWriteCloser, error) {
	conn := &L3Conn{
		easyConnectClient: c,
		sendErrCount:      0,
		recvErrCount:      0,
	}

	var err error
	conn.sendConn, err = c.SendConn()
	if err != nil {
		log.Printf("Error occurred while creating sendConn: %v", err)
		return nil, err
	}

	conn.recvConn, err = c.RecvConn()
	if err != nil {
		log.Printf("Error occurred while creating recvConn: %v", err)
		_ = conn.sendConn.Close()
		return nil, err
	}
	return conn, nil
}
