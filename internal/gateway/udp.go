package gateway

import (
	"encoding/binary"
	"io"
	"net"
	"runtime"
	"time"
)

// Keep one connected socket per tunnel. Frames contain only length and payload,
// so after the ACL check neither direction can select a different destination.
const maxUDPData = 65507

func relayUDP(stream net.Conn, target *net.UDPConn, idle time.Duration) {
	if runtime.GOOS == "darwin" {
		// The default macOS per-socket send limit is commonly just 9216 bytes.
		if err := target.SetWriteBuffer(256 << 10); err != nil {
			_ = target.SetWriteBuffer(64 << 10)
		}
	}
	refresh := func() {
		deadline := time.Now().Add(idle)
		_ = target.SetReadDeadline(deadline)
		_ = stream.SetReadDeadline(deadline)
	}
	abort := func() {
		_ = target.Close()
		_ = stream.Close()
	}
	refresh()
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer abort()
		ptr := tcpBuffers.Get().(*[]byte)
		defer tcpBuffers.Put(ptr)
		buf := *ptr
		for {
			if _, err := io.ReadFull(stream, buf[:2]); err != nil {
				return
			}
			n := int(binary.BigEndian.Uint16(buf[:2]))
			if n > maxUDPData {
				return
			}
			if _, err := io.ReadFull(stream, buf[:n]); err != nil {
				return
			}
			_ = target.SetWriteDeadline(time.Now().Add(10 * time.Second))
			if written, err := target.Write(buf[:n]); err != nil || written != n {
				return
			}
			refresh()
		}
	}()
	ptr := tcpBuffers.Get().(*[]byte)
	defer tcpBuffers.Put(ptr)
	buf := *ptr
	for {
		n, err := target.Read(buf[2:])
		if err != nil || n > maxUDPData {
			break
		}
		binary.BigEndian.PutUint16(buf[:2], uint16(n))
		_ = stream.SetWriteDeadline(time.Now().Add(10 * time.Second))
		if written, err := stream.Write(buf[:n+2]); err != nil || written != n+2 {
			break
		}
		refresh()
	}
	abort()
	<-done
}
