package gateway

import (
	"context"
	"net"
	"time"
)

const minDialBudget = 25 * time.Millisecond

type controlRequest struct {
	msg      Message
	deadline time.Time
}

// Keep pointers in the bounded queues so idle clients do not reserve space
// for hundreds of full messages. Each queued frame has a single owner.
type controlWriter struct {
	priority, normal chan *controlRequest
	done             chan struct{}
}

func newControlWriter(ctx context.Context, conn net.Conn, heartbeat <-chan time.Time, onError func(error)) *controlWriter {
	w := &controlWriter{
		priority: make(chan *controlRequest, 64), normal: make(chan *controlRequest, 128),
		done: make(chan struct{}),
	}
	go w.loop(ctx, conn, heartbeat, onError)
	return w
}

func (w *controlWriter) loop(ctx context.Context, conn net.Conn, heartbeat <-chan time.Time, onError func(error)) {
	defer close(w.done)
	for {
		var req *controlRequest
		// Drain heartbeats, probes and dial failures before normal dial requests.
		select {
		case <-ctx.Done():
			return
		case req = <-w.priority:
		default:
			select {
			case <-ctx.Done():
				return
			case req = <-w.priority:
			case <-heartbeat:
				req = &controlRequest{msg: Message{Kind: "ping"}, deadline: time.Now().Add(handshakeTimeout)}
			case req = <-w.normal:
			}
		}
		if err := req.write(conn); err != nil {
			if onError != nil {
				onError(err)
			}
			return
		}
	}
}

func (r *controlRequest) write(conn net.Conn) error {
	remaining := time.Until(r.deadline)
	dial := r.msg.Kind == "dial" || r.msg.Kind == "dialUdp"
	if remaining <= 0 || (dial && remaining < minDialBudget) {
		return nil // The owner has a pairing deadline. Never send a stale request.
	}
	if dial && r.msg.TimeoutMS > 0 {
		r.msg.TimeoutMS = remaining.Milliseconds()
	}
	if err := conn.SetWriteDeadline(r.deadline); err != nil {
		return err
	}
	return WriteMessage(conn, r.msg)
}

// Control readers must not block waiting for a response to reach the wire.
func (w *controlWriter) enqueuePriority(m Message, deadline time.Time) bool {
	select {
	case <-w.done:
		return false
	default:
	}
	select {
	case w.priority <- &controlRequest{msg: m, deadline: deadline}:
		return true
	default:
		return false
	}
}

func (w *controlWriter) wait() { <-w.done }
