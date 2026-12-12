package gateway

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"testing"
	"time"
)

func BenchmarkControlWriter(b *testing.B) {
	a, peer := net.Pipe()
	defer a.Close()
	defer peer.Close()
	for b.Loop() {
		ctx, cancel := context.WithCancel(b.Context())
		writer := newControlWriter(ctx, a, nil, nil)
		cancel()
		writer.wait()
	}
}

// Cycle through the whole list, including hits near the start and the end.
func BenchmarkTargetACL(b *testing.B) {
	for _, kind := range []string{"IP", "CIDR", "Suffix", "Domain", "Ports"} {
		for _, n := range []int{1, 4096} {
			b.Run(fmt.Sprintf("%s/%d", kind, n), func(b *testing.B) {
				rules, hosts := make([]string, n), make([]string, n)
				ports := make([]uint16, n)
				for i := range rules {
					ports[i] = 22
					ip := fmt.Sprintf("10.%d.%d", i/256, i%256)
					domain := fmt.Sprintf("db%d.corp.internal", i)
					switch kind {
					case "IP":
						rules[i], hosts[i] = ip+".1:22", ip+".1"
					case "CIDR":
						rules[i], hosts[i] = ip+".0/24:20-30", ip+".1"
					case "Suffix":
						rules[i], hosts[i] = "*."+domain+":22", "dev."+domain
					case "Domain":
						rules[i], hosts[i] = domain+":22", domain
					case "Ports":
						ports[i] = uint16(2*i + 1)
						rules[i], hosts[i] = fmt.Sprintf("db.internal:%d", ports[i]), "db.internal"
					}
				}
				acl, err := compileTargetACL(rules)
				if err != nil {
					b.Fatal(err)
				}
				i := 0
				for b.Loop() {
					if !acl.allowed(hosts[i], ports[i]) {
						b.Fatal(hosts[i])
					}
					i = (i + 1) % n
				}
			})
		}
	}
}

func BenchmarkClients(b *testing.B) {
	routes := make([]Route, 4096)
	for i := range routes {
		routes[i] = Route{ID: fmt.Sprintf("site-%04d", i), ClientToken: testClientToken, AccessToken: testAccessToken}
	}
	s, err := NewServer(ServerConfig{Listen: "unused", Routes: routes})
	if err != nil {
		b.Fatal(err)
	}
	for b.Loop() {
		if len(s.Clients()) != len(routes) {
			b.Fatal("incomplete snapshot")
		}
	}
}

func benchmarkTransports(b *testing.B, run func(*testing.B, *fixture)) {
	for _, mode := range []struct {
		name  string
		setup func(testing.TB) *fixture
	}{{"TCP", setupPlainTCP}, {"TLS", setup}} {
		b.Run(mode.name, func(b *testing.B) { run(b, mode.setup(b)) })
	}
}

// Open includes both gateway connections, target dial, ready and caller close.
// Echo measures one round trip through an already established tunnel.
func BenchmarkGateway(b *testing.B) {
	benchmarkTransports(b, func(b *testing.B, f *fixture) {
		addr := target(b, false)
		f.startClient(b, []string{addr})
		open := openMessage(addr)
		// Use a fixed iteration count for repeated runs. Each open exercises
		// three real TCP connections and consumes local ephemeral ports.
		b.Run("Open", func(b *testing.B) {
			for b.Loop() {
				conn, reply := f.exchange(b, open)
				conn.Close()
				if reply.Kind != "ready" {
					b.Fatal(reply.Kind, reply.Error)
				}
			}
		})
		for _, size := range []int{64, 256 << 10} {
			b.Run(fmt.Sprintf("Echo/%d", size), func(b *testing.B) {
				conn, reply := f.request(b, open)
				if reply.Kind != "ready" {
					b.Fatal(reply.Kind, reply.Error)
				}
				_ = conn.SetDeadline(time.Now().Add(time.Minute))
				src := bytes.Repeat([]byte{0, 0xff, 0xab, 1}, size/4)
				dst := make([]byte, size)
				b.SetBytes(int64(size))
				for b.Loop() {
					if _, err := conn.Write(src); err != nil {
						b.Fatal(err)
					}
					if _, err := io.ReadFull(conn, dst); err != nil || !bytes.Equal(dst, src) {
						b.Fatalf("echo mismatch or read failure: %v", err)
					}
				}
			})
		}
	})
}

// Stream real tunnel bytes in one direction at a time, independently of disk I/O.
// Include the receiving side's data check and wait for the final byte.
func BenchmarkStream(b *testing.B) {
	benchmarkTransports(b, func(b *testing.B, f *fixture) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			b.Fatal(err)
		}
		defer ln.Close()
		address := ln.Addr().String()
		f.startClient(b, []string{address})
		for _, direction := range []string{"Upload", "Download"} {
			b.Run(direction, func(b *testing.B) {
				access, reply := f.request(b, openMessage(address))
				if reply.Kind != "ready" {
					b.Fatal(reply.Kind, reply.Error)
				}
				peer, err := ln.Accept()
				if err != nil {
					b.Fatal(err)
				}
				defer peer.Close()
				deadline := time.Now().Add(time.Minute)
				_ = access.SetDeadline(deadline)
				_ = peer.SetDeadline(deadline)
				sender, receiver := access, peer
				if direction == "Download" {
					sender, receiver = peer, access
				}
				data := bytes.Repeat([]byte{0, 1, 255, 127}, 64<<10)
				buf := make([]byte, len(data))
				done := make(chan error, 1)
				b.SetBytes(int64(len(data)))
				b.ResetTimer()
				go func() {
					for range b.N {
						if _, err := io.ReadFull(receiver, buf); err != nil || !bytes.Equal(data, buf) {
							receiver.Close()
							done <- fmt.Errorf("stream mismatch or read error: %v", err)
							return
						}
					}
					done <- nil
				}()
				for range b.N {
					if n, err := sender.Write(data); err != nil || n != len(data) {
						b.Fatalf("wrote %d bytes: %v", n, err)
					}
				}
				if err := <-done; err != nil {
					b.Fatal(err)
				}
				b.StopTimer()
			})
		}
	})
}
