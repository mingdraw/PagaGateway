package gateway

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"errors"
	"log"
	"net"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"
)

type livenessProbe struct {
	id       string
	deadline time.Time
	done     chan struct{}
}

type agent struct {
	conn                          net.Conn
	writer                        *controlWriter
	ctx                           context.Context
	cancel                        context.CancelFunc
	dialFeedback, serverPing, udp bool
	maxTunnels                    int
	version, address              string

	// Protected by Server.mu. The writer is published when online becomes true.
	online                       bool
	probe                        *livenessProbe
	pending, active              int
	connectedAt, lastHeartbeatAt time.Time
}

type work struct {
	conn  net.Conn
	error string
}

type pending struct {
	agent    *agent
	udp      bool
	deadline time.Time
	ready    chan work
	closed   chan struct{}
}

type serverRoute struct {
	clientToken, accessToken [sha256.Size]byte
	index                    int // stable position in the sorted client list
}

type Server struct {
	config       ServerConfig
	probeTimeout time.Duration
	routes       map[string]serverRoute

	mu              sync.Mutex
	clients         []ClientInfo
	agents          map[string]*agent
	pending         map[string]*pending
	tunnels, active int // Each tunnel reserves two slots, even while pending.
}

func NewServer(c ServerConfig) (*Server, error) {
	if c.Listen == "" || len(c.Routes) == 0 {
		return nil, errors.New("listen and routes are required")
	}
	if (c.CertFile == "") != (c.KeyFile == "") {
		return nil, errors.New("cert_file and key_file must both be set for TLS, or both omitted for plaintext TCP")
	}
	if c.MaxConnections == 0 {
		c.MaxConnections = 1024
	}
	if c.MaxConnections < 2 {
		return nil, errors.New("max_connections must be at least 2")
	}
	ordered := slices.Clone(c.Routes)
	c.Routes = nil
	slices.SortFunc(ordered, func(a, b Route) int { return strings.Compare(a.ID, b.ID) })
	s := &Server{
		config: c, probeTimeout: 2 * time.Second,
		agents: make(map[string]*agent), pending: make(map[string]*pending),
		routes: make(map[string]serverRoute, len(ordered)), clients: make([]ClientInfo, len(ordered)),
	}
	for i, r := range ordered {
		if !validID(r.ID) || (i > 0 && ordered[i-1].ID == r.ID) {
			return nil, errors.New("route IDs must be unique and use 1-64 letters, digits, hyphens or underscores")
		}
		if r.ClientToken == "" || r.AccessToken == "" {
			return nil, errors.New("client_token and access_token are required")
		}
		client, access := sha256.Sum256([]byte(r.ClientToken)), sha256.Sum256([]byte(r.AccessToken))
		if subtle.ConstantTimeCompare(client[:], access[:]) == 1 {
			return nil, errors.New("client and access tokens must be different")
		}
		if r.MaxTunnels < 0 {
			return nil, errors.New("route max_tunnels must not be negative")
		}
		s.routes[r.ID] = serverRoute{client, access, i}
		s.clients[i] = ClientInfo{ID: r.ID, Status: "offline", MaxTunnels: r.MaxTunnels}
	}
	return s, nil
}

func (s *Server) ListenAndServe(ctx context.Context) error {
	ln, err := s.Listen()
	if err != nil {
		return err
	}
	return s.Serve(ctx, ln)
}

// CheckTLS preflights a restart from the original working directory without binding a port.
func (s *Server) CheckTLS(dir string) error {
	_, err := s.tlsConfig(dir)
	return err
}

func (s *Server) tlsConfig(dir string) (*tls.Config, error) {
	if s.config.CertFile == "" {
		return nil, nil
	}
	resolve := func(path string) string {
		if dir == "" || filepath.IsAbs(path) {
			return path
		}
		return filepath.Join(dir, path)
	}
	cert, err := tls.LoadX509KeyPair(resolve(s.config.CertFile), resolve(s.config.KeyFile))
	if err != nil {
		return nil, errors.New("cannot load TLS certificate/key")
	}
	return &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{cert}}, nil
}

// Listen binds a TLS or plaintext TCP listener according to the configuration.
func (s *Server) Listen() (net.Listener, error) {
	cfg, err := s.tlsConfig("")
	if err != nil {
		return nil, err
	}
	if cfg != nil {
		return tls.Listen("tcp", s.config.Listen, cfg)
	}
	ln, err := net.Listen("tcp", s.config.Listen)
	if err == nil {
		log.Print(PlainTCPWarning)
	}
	return ln, err
}

// Serve accepts a listener prepared by Listen. Intake slots remain available
// for work connections and busy responses when the committed budget is full.
func (s *Server) Serve(ctx context.Context, ln net.Listener) error {
	var wg sync.WaitGroup
	var mu sync.Mutex
	connections := map[net.Conn]struct{}{}
	maxHandshakes := min(128, max(4, s.config.MaxConnections))
	handshakes := 0
	stopAccept := context.AfterFunc(ctx, func() { _ = ln.Close() })
	defer func() {
		stopAccept()
		_ = ln.Close()
		mu.Lock()
		remaining := connections
		connections = nil // No more accepts. Deferred deletes on a nil map are safe.
		mu.Unlock()
		for c := range remaining {
			_ = c.Close()
		}
		wg.Wait()
	}()
	var delay time.Duration
	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			if !isTransientAcceptError(err) {
				return err
			}
			delay = min(max(5*time.Millisecond, delay*2), time.Second)
			select {
			case <-ctx.Done():
				return nil
			case <-time.After(delay):
			}
			continue
		}
		delay = 0
		mu.Lock()
		if handshakes >= maxHandshakes || len(connections)-s.config.MaxConnections >= maxHandshakes || ctx.Err() != nil {
			mu.Unlock()
			_ = conn.Close()
			continue
		}
		connections[conn] = struct{}{}
		handshakes++
		mu.Unlock()
		wg.Add(1)
		go func() {
			defer wg.Done()
			handshaking := true
			defer func() {
				_ = conn.Close()
				mu.Lock()
				if handshaking {
					handshakes--
				}
				delete(connections, conn)
				mu.Unlock()
			}()
			s.handle(conn, func() {
				mu.Lock()
				handshaking = false
				handshakes--
				mu.Unlock()
			})
		}()
	}
}

func isTransientAcceptError(err error) bool {
	var timeout interface{ Timeout() bool }
	var temp interface{ Temporary() bool }
	return !errors.Is(err, net.ErrClosed) && (errors.As(err, &timeout) && timeout.Timeout() ||
		errors.As(err, &temp) && temp.Temporary() || isTransientAcceptErrno(err))
}

func reject(c net.Conn, code string) {
	_ = WriteMessage(c, Message{Kind: "error", Error: code})
}

func (s *Server) handle(c net.Conn, admitted func()) {
	deadline := time.Now().Add(handshakeTimeout)
	_ = c.SetDeadline(deadline)
	m, err := ReadMessage(c)
	if err != nil {
		return
	}
	// Negotiated work streams only receive target bytes, even on rejection.
	rejectFrame := func(code string) {
		if (m.Kind != "work" && m.Kind != "workUdp") || !m.DialFeedback {
			reject(c, code)
		}
	}
	route, ok := s.routes[m.ClientID]
	if !ok {
		rejectFrame("unauthorized")
		return
	}
	info := &s.clients[route.index]
	switch m.Kind {
	case "register", "work", "workUdp":
		if !matchesToken(m.Token, route.clientToken) {
			rejectFrame("unauthorized")
			return
		}
		if m.Kind == "register" {
			s.register(c, m, info, deadline, admitted)
			return
		}
		s.mu.Lock()
		var p *pending
		if req := s.pending[m.ID]; req != nil && req.udp == (m.Kind == "workUdp") {
			p = s.claimPendingLocked(m.ID, s.agents[m.ClientID])
		}
		s.mu.Unlock()
		if p == nil {
			rejectFrame("unknownRequest")
			return
		}
		admitted()
		p.ready <- work{conn: c, error: m.Error}
		<-p.closed
	case "open", "openUdp":
		switch {
		case !matchesToken(m.Token, route.accessToken):
			reject(c, "unauthorized")
		case m.Host == "" || len(m.Host) > 253 || m.Port == 0:
			reject(c, "invalidTarget")
		default:
			s.open(c, m, info, deadline, admitted)
		}
	default:
		reject(c, "invalidKind")
	}
}

// Only the agent owning this live request can complete it, and only once.
func (s *Server) claimPendingLocked(id string, a *agent) *pending {
	p := s.pending[id]
	if p == nil || p.agent != a || a.ctx.Err() != nil || !time.Now().Before(p.deadline) {
		return nil
	}
	delete(s.pending, id)
	return p
}

// Concurrent replacements share one ping. Never hold the server lock while
// waiting for the old connection, and never evict a different registration.
func (s *Server) install(info *ClientInfo, a *agent, deadline time.Time) (*agent, string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	old := s.agents[info.ID]
	if old != nil && old.ctx.Err() == nil {
		if !old.online || !old.serverPing {
			return nil, "clientAlreadyOnline"
		}
		if old.probe == nil {
			p := &livenessProbe{id: RandomID(), deadline: time.Now().Add(s.probeTimeout), done: make(chan struct{})}
			if p.deadline.After(deadline) || !old.writer.enqueuePriority(Message{Kind: "ping", ID: p.id}, p.deadline) {
				return nil, "clientAlreadyOnline"
			}
			old.probe = p
		} else if old.probe.deadline.After(deadline) {
			return nil, "clientAlreadyOnline"
		}
		p := old.probe
		s.mu.Unlock()
		select {
		case <-p.done:
		case <-old.ctx.Done():
		case <-time.After(time.Until(p.deadline)):
		}
		s.mu.Lock()
		current := s.agents[info.ID]
		if current != nil && (current != old || (old.probe != p && old.ctx.Err() == nil)) {
			return nil, "clientAlreadyOnline"
		}
		old = current
	}
	if old == nil && len(s.agents)+2*s.tunnels >= s.config.MaxConnections {
		info.BusyRejects++
		return nil, "gatewayBusy"
	}
	if old != nil {
		old.cancel()
	}
	s.agents[info.ID] = a
	return old, ""
}

func (s *Server) register(c net.Conn, m Message, info *ClientInfo, deadline time.Time, admitted func()) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	limit := max(0, m.MaxTunnels)
	if info.MaxTunnels > 0 && (limit == 0 || info.MaxTunnels < limit) {
		limit = info.MaxTunnels
	}
	a := &agent{
		conn: c, ctx: ctx, cancel: cancel,
		address: c.RemoteAddr().String(), maxTunnels: limit,
		dialFeedback: m.DialFeedback, serverPing: m.ServerPing, udp: m.UDP && m.DialFeedback,
		version: cleanClientVersion(m.ClientVersion),
	}
	if a.version == "" {
		a.version = LegacyClientVersion
	}
	old, code := s.install(info, a, deadline)
	if code != "" {
		reject(c, code)
		return
	}
	if old != nil {
		_ = old.conn.Close()
	}
	admitted()
	defer func() {
		s.mu.Lock()
		if s.agents[m.ClientID] == a {
			delete(s.agents, m.ClientID)
		}
		s.mu.Unlock()
	}()
	if WriteMessage(c, Message{Kind: "registered", DialFeedback: a.dialFeedback, ServerPing: a.serverPing, UDP: a.udp}) != nil {
		return
	}
	a.writer = newControlWriter(ctx, c, nil, func(error) { cancel(); _ = c.Close() })
	defer func() { cancel(); _ = c.Close(); a.writer.wait() }()
	s.mu.Lock()
	a.online = true
	a.connectedAt = time.Now().UTC()
	s.mu.Unlock()
	for {
		_ = c.SetReadDeadline(time.Now().Add(35 * time.Second))
		msg, err := ReadMessage(c)
		if err != nil {
			return
		}
		switch {
		case msg.Kind == "ping", a.serverPing && msg.Kind == "pong":
			s.mu.Lock()
			a.lastHeartbeatAt = time.Now().UTC()
			if p := a.probe; p != nil && (msg.Kind == "ping" || msg.ID == "" || p.id == msg.ID) {
				close(p.done)
				a.probe = nil
			}
			s.mu.Unlock()
			if msg.Kind == "ping" && !a.writer.enqueuePriority(Message{Kind: "pong"}, time.Now().Add(handshakeTimeout)) {
				return
			}
		case a.dialFeedback && msg.Kind == "dialFailed":
			s.mu.Lock()
			p := s.claimPendingLocked(msg.ID, a)
			s.mu.Unlock()
			if p != nil {
				p.ready <- work{error: msg.Error}
			}
		default:
			return
		}
	}
}

// One budget covers queueing, writing and pairing. A work connection or a
// dial failure already acknowledges delivery, so no per-write ack is needed.
func (p *pending) pair(request Message) work {
	timeout := work{error: "targetTimeout"}
	offline := work{error: "clientOffline"}
	remaining := time.Until(p.deadline)
	if remaining < minDialBudget {
		return timeout
	}
	if p.agent.dialFeedback {
		request.TimeoutMS = remaining.Milliseconds()
	}
	expired := time.After(remaining)
	select {
	case p.agent.writer.normal <- &controlRequest{msg: request, deadline: p.deadline}:
	case <-p.agent.ctx.Done():
		return offline
	case <-expired:
		return timeout
	}
	select {
	case w := <-p.ready:
		if w.conn == nil || w.error != "" {
			w.error = dialFailureCode(w.error)
		}
		return w
	case <-p.agent.ctx.Done():
		return offline
	case <-expired:
		return timeout
	}
}

func (s *Server) open(c net.Conn, m Message, info *ClientInfo, deadline time.Time, admitted func()) {
	started := time.Now()
	deadline = withTimeoutHint(deadline, m.TimeoutMS)
	_ = c.SetWriteDeadline(deadline)
	// Leave time for the result frame within the original access deadline.
	remaining := time.Until(deadline)
	if remaining < minDialBudget {
		reject(c, "targetTimeout")
		return
	}
	pairDeadline := deadline.Add(-min(100*time.Millisecond, remaining/10))
	udp := m.Kind == "openUdp"
	s.mu.Lock()
	a := s.agents[m.ClientID]
	code := ""
	switch {
	case a == nil || !a.online || a.ctx.Err() != nil:
		code = "clientOffline"
	case udp && !a.udp:
		code = "udpUnavailable"
	case a.maxTunnels > 0 && a.active+a.pending >= a.maxTunnels:
		code = "clientBusy"
	case s.tunnels >= (s.config.MaxConnections-len(s.agents))/2:
		code = "gatewayBusy"
	}
	if code != "" {
		if code == "clientBusy" || code == "gatewayBusy" {
			info.BusyRejects++
		}
		s.mu.Unlock()
		reject(c, code)
		return
	}
	id := RandomID()
	p := &pending{agent: a, udp: udp, deadline: pairDeadline, ready: make(chan work, 1), closed: make(chan struct{})}
	a.pending++
	s.tunnels++
	s.pending[id] = p
	s.mu.Unlock()
	admitted()
	active := false
	defer func() {
		close(p.closed)
		s.mu.Lock()
		delete(s.pending, id)
		s.tunnels--
		if active {
			a.active--
			s.active--
		} else {
			a.pending--
		}
		s.mu.Unlock()
	}()
	dial, ready := "dial", "ready"
	if udp {
		dial, ready = "dialUdp", "readyUdp"
	}
	w := p.pair(Message{Kind: dial, ID: id, Host: m.Host, Port: m.Port})
	if w.error != "" {
		if w.error == "clientBusy" {
			s.mu.Lock()
			info.BusyRejects++
			s.mu.Unlock()
		}
		reject(c, w.error)
		return
	}
	if a.ctx.Err() != nil {
		reject(c, "clientOffline")
		return
	}
	if WriteMessage(c, Message{Kind: ready}) != nil {
		return
	}
	s.mu.Lock()
	active = true
	a.pending--
	a.active++
	s.active++
	info.LastOpenMicros = time.Since(started).Microseconds()
	s.mu.Unlock()
	_ = c.SetDeadline(time.Time{})
	_ = w.conn.SetDeadline(time.Time{})
	defer context.AfterFunc(a.ctx, func() { _ = c.Close(); _ = w.conn.Close() })()
	relay(c, w.conn)
}
