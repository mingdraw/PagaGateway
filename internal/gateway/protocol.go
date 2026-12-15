// Package gateway implements the Page v1 reverse relay used by PagaShell.
package gateway

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

const (
	MaxFrame              = 8192
	handshakeTimeout      = 15 * time.Second
	relayHalfCloseTimeout = 30 * time.Second
)

func relayBuffers(size int) sync.Pool {
	return sync.Pool{New: func() any {
		buf := make([]byte, size)
		return &buf
	}}
}

var (
	tcpBuffers          = relayBuffers(64 << 10)
	tlsBuffers          = relayBuffers(16 << 10) // TLS reads deliver at most one plaintext record.
	errInvalidFrameSize = errors.New("invalid frame size")
	errInvalidPageFrame = errors.New("invalid Page v1 frame")
	errInvalidFrame     = errors.New("invalid frame")
)

// After ready the stream carries TCP bytes, after readyUdp it carries datagrams.
type Message struct {
	Version       int    `json:"version"`
	Kind          string `json:"kind"`
	ClientID      string `json:"client_id,omitempty"`
	ClientVersion string `json:"client_version,omitempty"`
	Token         string `json:"token,omitempty"`
	ID            string `json:"id,omitempty"`
	Host          string `json:"host,omitempty"`
	Port          uint16 `json:"port,omitempty"`
	Error         string `json:"error,omitempty"`
	MaxTunnels    int    `json:"max_tunnels,omitempty"`
	DialFeedback  bool   `json:"dial_feedback,omitempty"`
	ServerPing    bool   `json:"server_ping,omitempty"`
	UDP           bool   `json:"udp,omitempty"`
	TimeoutMS     int64  `json:"timeout_ms,omitempty"`
}

func ReadMessage(r io.Reader) (Message, error) {
	var header [4]byte
	if _, err := io.ReadFull(r, header[:]); err != nil {
		return Message{}, err
	}
	size := binary.BigEndian.Uint32(header[:])
	if size == 0 || size > MaxFrame {
		return Message{}, errInvalidFrameSize
	}
	data := make([]byte, size)
	if _, err := io.ReadFull(r, data); err != nil {
		return Message{}, err
	}
	var m Message
	if err := json.Unmarshal(data, &m); err != nil || m.Version != 1 {
		return Message{}, errInvalidPageFrame
	}
	return m, nil
}

func WriteMessage(w io.Writer, m Message) error {
	m.Version = 1
	data, err := json.Marshal(m)
	if err != nil || len(data) > MaxFrame {
		return errInvalidFrame
	}
	frame := make([]byte, 4+len(data))
	binary.BigEndian.PutUint32(frame, uint32(len(data)))
	copy(frame[4:], data)
	n, err := w.Write(frame)
	if err == nil && n != len(frame) {
		return io.ErrShortWrite
	}
	return err
}

// RandomID returns 256 bits of randomness encoded for Page and local management.
func RandomID() string {
	var data [32]byte
	rand.Read(data[:])
	return hex.EncodeToString(data[:])
}

func matchesToken(token string, digest [sha256.Size]byte) bool {
	hash := sha256.Sum256([]byte(token))
	return subtle.ConstantTimeCompare(hash[:], digest[:]) == 1
}

// Older Page v1 peers omit the hint. A peer cannot extend our own deadline.
func withTimeoutHint(deadline time.Time, millis int64) time.Time {
	if millis > 0 && millis < handshakeTimeout.Milliseconds() {
		if hint := time.Now().Add(time.Duration(millis) * time.Millisecond); hint.Before(deadline) {
			return hint
		}
	}
	return deadline
}

func dialFailureCode(code string) string {
	switch code {
	case "clientBusy", "workUnavailable", "targetDenied", "targetTimeout":
		return code
	default:
		return "targetUnavailable"
	}
}

// Preserve TCP half-close so request/EOF/response protocols can drain replies,
// while bounding idle half-close duration so stalled peers cannot leak slots.
// TLS CloseWrite sends close_notify without closing the read direction.
func relay(a, b net.Conn) {
	relayWithHalfCloseTimeout(a, b, relayHalfCloseTimeout)
}

func relayWithHalfCloseTimeout(a, b net.Conn, idle time.Duration) {
	var halfClosed atomic.Bool
	refresh := func(src, dst net.Conn) {
		deadline := time.Now().Add(idle)
		_ = src.SetReadDeadline(deadline)
		_ = dst.SetWriteDeadline(deadline)
	}
	abort := func() { _ = a.Close(); _ = b.Close() }
	copyOne := func(dst, src net.Conn) {
		pool := &tcpBuffers
		if _, ok := src.(*tls.Conn); ok {
			pool = &tlsBuffers
		}
		bufPtr := pool.Get().(*[]byte)
		defer pool.Put(bufPtr)
		buf := *bufPtr
		for {
			n, err := src.Read(buf)
			if n > 0 {
				if halfClosed.Load() {
					refresh(src, dst)
				}
				for off := 0; off < n; {
					written, werr := dst.Write(buf[off:n])
					if werr != nil || written == 0 {
						abort()
						return
					}
					off += written
				}
			}
			if err == nil {
				continue
			}
			if !errors.Is(err, io.EOF) {
				abort()
				return
			}
			if c, ok := dst.(interface{ CloseWrite() error }); ok {
				_ = c.CloseWrite()
			} else {
				_ = dst.Close()
			}
			if idle > 0 && !halfClosed.Swap(true) {
				refresh(dst, src)
			}
			return
		}
	}
	done := make(chan struct{})
	go func() {
		copyOne(a, b)
		close(done)
	}()
	copyOne(b, a)
	<-done
}
