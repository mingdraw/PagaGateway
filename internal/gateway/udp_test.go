package gateway

import (
	"bytes"
	"encoding/binary"
	"io"
	"net"
	"testing"
	"time"
)

func listenUDP(t *testing.T) *net.UDPConn {
	t.Helper()
	s, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	_ = s.SetDeadline(time.Now().Add(5 * time.Second))
	_ = s.SetWriteBuffer(256 << 10)
	return s
}

func TestUDPFramingAndACL(t *testing.T) {
	for name, start := range map[string]func(testing.TB) *fixture{"tls": setup, "plain": setupPlainTCP} {
		t.Run(name, func(t *testing.T) {
			dest := listenUDP(t)
			f := start(t)
			f.startClientWithACL(t, []string{"*"}, []string{dest.LocalAddr().String()}, 1)
			msg := openMessage(dest.LocalAddr().String())
			msg.Kind = "openUdp"
			invalid := msg
			invalid.Token = testClientToken
			if _, reply := f.request(t, invalid); reply.Error != "unauthorized" {
				t.Fatal(reply)
			}
			denied := msg
			denied.Port = 1
			if _, reply := f.request(t, denied); reply.Error != "targetDenied" {
				t.Fatal(reply)
			}
			conn, reply := f.request(t, msg)
			if reply.Kind != "readyUdp" {
				t.Fatal(reply)
			}
			if _, reply := f.request(t, openMessage(dest.LocalAddr().String())); reply.Error != "clientBusy" {
				t.Fatal(reply)
			}
			var sender *net.UDPAddr
			buf := make([]byte, 65536)
			for _, size := range []int{0, 1, 1350, 4096, 9217, maxUDPData, 29} {
				data := bytes.Repeat([]byte{byte(size)}, size)
				header := []byte{byte(size >> 8), byte(size)}
				// Split a frame inside the length prefix, including for empty UDP.
				if _, err := conn.Write(header[:1]); err != nil {
					t.Fatal(err)
				}
				if _, err := conn.Write(append(header[1:], data...)); err != nil {
					t.Fatal(err)
				}
				n, source, err := dest.ReadFromUDP(buf)
				if err != nil || !bytes.Equal(buf[:n], data) {
					t.Fatalf("upload size %d read %d: %v", size, n, err)
				}
				if sender != nil && sender.String() != source.String() {
					t.Fatal("source changed")
				}
				sender = source
				if _, err := dest.WriteToUDP(data, source); err != nil {
					t.Fatal(err)
				}
				if _, err := io.ReadFull(conn, buf[:size+2]); err != nil {
					t.Fatal(err)
				}
				if int(binary.BigEndian.Uint16(buf)) != size || !bytes.Equal(data, buf[2:size+2]) {
					t.Fatal("reply corrupted")
				}
			}
			if _, err := conn.Write([]byte{0xff, 0xff}); err != nil {
				t.Fatal(err)
			}
			if n, err := conn.Read(buf); n != 0 || err != io.EOF {
				t.Fatalf("invalid datagram kept open: %d %v", n, err)
			}
		})
	}
}

func TestUDPOnlyWithExplicitPermission(t *testing.T) {
	if _, err := NewClient(ClientConfig{Server: "127.0.0.1:1", ID: "office", Token: testClientToken, Allow: []string{"*"}, AllowUDP: []string{"invalid"}}); err == nil {
		t.Fatal("invalid UDP ACL accepted")
	}
	f := setupPlainTCP(t)
	tcp := target(t, false)
	f.startClient(t, []string{"*"})
	msg := openMessage(tcp)
	msg.Kind = "openUdp"
	if _, reply := f.request(t, msg); reply.Error != "udpUnavailable" {
		t.Fatal(reply)
	}
	if _, reply := f.request(t, openMessage(tcp)); reply.Kind != "ready" {
		t.Fatal(reply)
	}
}

func TestUDPWorkCannotBeClaimedByTCP(t *testing.T) {
	f := setupPlainTCP(t)
	ctrl, reg := f.request(t, Message{Kind: "register", ClientID: "office", Token: testClientToken, UDP: true, DialFeedback: true})
	if !reg.UDP {
		t.Fatal(reg)
	}
	f.waitOnline(t, true)
	msg := openMessage("127.0.0.1:443")
	msg.Kind = "openUdp"
	access := sendFixtureMessage(t, f.address, msg)
	dial := readFixtureMessage(t, ctrl, "dialUdp")
	req := Message{Kind: "work", ClientID: "office", Token: testClientToken, ID: dial.ID}
	if _, reply := f.request(t, req); reply.Error != "unknownRequest" {
		t.Fatal(reply)
	}
	req.Kind = "workUdp"
	sendFixtureMessage(t, f.address, req)
	readFixtureMessage(t, access, "readyUdp")
}

func TestUDPIdleAndIncompleteFrameReleaseBothDirections(t *testing.T) {
	target := listenUDP(t)
	udp, err := net.DialUDP("udp4", nil, target.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	stream, peer := net.Pipe()
	defer peer.Close()
	done := make(chan struct{})
	go func() { relayUDP(stream, udp, 100*time.Millisecond); close(done) }()
	if _, err := peer.Write([]byte{0, 10, 1}); err != nil {
		t.Fatal(err)
	}
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("partial frame leaked UDP session")
	}
	if _, err := udp.Write([]byte("test")); err == nil {
		t.Fatal("datagram socket was not closed")
	}
}
