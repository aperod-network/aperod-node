package p2p_test

import (
	"bytes"
	"net"
	"testing"
	"time"

	"github.com/aperod/aperod/p2p"
)

type bytesConn struct {
	*bytes.Reader
}

func (c *bytesConn) Write(b []byte) (int, error)      { return len(b), nil }
func (c *bytesConn) Close() error                     { return nil }
func (c *bytesConn) LocalAddr() net.Addr              { return &net.TCPAddr{} }
func (c *bytesConn) RemoteAddr() net.Addr             { return &net.TCPAddr{} }
func (c *bytesConn) SetDeadline(time.Time) error      { return nil }
func (c *bytesConn) SetReadDeadline(time.Time) error  { return nil }
func (c *bytesConn) SetWriteDeadline(time.Time) error { return nil }

// FuzzReadMsg ensures arbitrary untrusted wire bytes never panic ReadMsg.
func FuzzReadMsg(f *testing.F) {
	f.Add([]byte{})
	f.Add([]byte{0x01, 0x00, 0x00, 0x00, 0x02, '{', '}'})
	f.Add([]byte{0x10, 0xff, 0xff, 0xff, 0xff})
	f.Add([]byte{0x41, 0x00, 0x00, 0x00, 0x10, '{', '"', 'a', 'd', 'd', 'r', 's', '"', ':', '[', ']', '}'})

	f.Fuzz(func(t *testing.T, raw []byte) {
		if len(raw) > 1<<20 {
			return
		}
		_, _, _ = p2p.ReadMsg(&bytesConn{bytes.NewReader(raw)})
	})
}
