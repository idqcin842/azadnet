// Package tunnel multiplexes TCP sessions over one sealed WebSocket transport
// to the AzadNet Cloudflare Worker relay.
package tunnel

import (
	"errors"
	"fmt"
	"net"
	"os"
	"sync"
	"time"

	"github.com/idqcin842/azadnet/internal/xcrypto"
	"github.com/idqcin842/azadnet/internal/xrf"
)

// Transport is a message-oriented connection (see xws.Conn).
type Transport interface {
	ReadMessage() ([]byte, error)
	WriteMessage([]byte) error
	Close() error
}

// Client multiplexes sessions over one transport.
type Client struct {
	tr      Transport
	key     []byte
	writeMu sync.Mutex

	mu      sync.Mutex
	sess    map[uint32]*session
	nextSID uint32

	done     chan struct{}
	closeOne sync.Once
	err      error
}

// New starts the read loop and returns a ready client.
func New(tr Transport, psk []byte) *Client {
	c := &Client{
		tr:      tr,
		key:     xcrypto.DeriveKey(psk, xcrypto.LabelFrame),
		sess:    make(map[uint32]*session),
		nextSID: 1,
		done:    make(chan struct{}),
	}
	go c.readLoop()
	return c
}

// ErrClosed is returned when the tunnel client is closed.
var ErrClosed = errors.New("tunnel: closed")

// Open creates a new TCP session to target ("host:port") through the worker.
func (c *Client) Open(target string) (net.Conn, error) {
	sid := c.allocSID()
	s := newSession(c, sid, target)
	c.mu.Lock()
	c.sess[sid] = s
	c.mu.Unlock()

	if err := c.send(xrf.Frame{Type: xrf.Open, SID: sid, Payload: []byte(target)}); err != nil {
		c.drop(sid)
		return nil, err
	}

	select {
	case <-s.ready:
	case <-c.done:
		return nil, ErrClosed
	case <-time.After(30 * time.Second):
		c.drop(sid)
		return nil, errors.New("tunnel: open timeout")
	}
	if s.openErr != nil {
		c.drop(sid)
		return nil, s.openErr
	}
	return s, nil
}

// Close tears down the client and the transport.
func (c *Client) Close() error {
	c.closeOne.Do(func() {
		c.mu.Lock()
		c.err = ErrClosed
		sessions := make([]*session, 0, len(c.sess))
		for _, s := range c.sess {
			sessions = append(sessions, s)
		}
		c.sess = map[uint32]*session{}
		c.mu.Unlock()
		for _, s := range sessions {
			s.finish(ErrClosed)
		}
		close(c.done)
		_ = c.tr.Close()
	})
	return nil
}

// KeepAlive sends periodic pings until the client is closed.
func (c *Client) KeepAlive(interval time.Duration) {
	go func() {
		t := time.NewTicker(interval)
		defer t.Stop()
		for {
			select {
			case <-c.done:
				return
			case <-t.C:
				_ = c.send(xrf.Frame{Type: xrf.Ping})
			}
		}
	}()
}

func (c *Client) allocSID() uint32 {
	c.mu.Lock()
	defer c.mu.Unlock()
	sid := c.nextSID
	c.nextSID++
	return sid
}

func (c *Client) drop(sid uint32) {
	c.mu.Lock()
	delete(c.sess, sid)
	c.mu.Unlock()
}

func (c *Client) send(f xrf.Frame) error {
	buf := xrf.Encode(nil, f)
	sealed := xcrypto.Seal(c.key, buf)
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	return c.tr.WriteMessage(sealed)
}

func (c *Client) readLoop() {
	for {
		msg, err := c.tr.ReadMessage()
		if err != nil {
			_ = c.Close()
			return
		}
		plain, err := xcrypto.Open(c.key, msg)
		if err != nil {
			// Undecryptable traffic: ignore and continue (probing resistance).
			continue
		}
		frames, err := xrf.DecodeAll(plain)
		if err != nil {
			continue
		}
		for _, f := range frames {
			c.dispatch(f)
		}
	}
}

func (c *Client) dispatch(f xrf.Frame) {
	c.mu.Lock()
	s := c.sess[f.SID]
	c.mu.Unlock()

	switch f.Type {
	case xrf.Ok:
		if s != nil {
			s.markOpened(nil)
		}
	case xrf.Err:
		if s != nil {
			s.markOpened(fmt.Errorf("tunnel: remote error: %s", string(f.Payload)))
		}
	case xrf.Data:
		if s != nil {
			s.push(f.Payload)
		}
	case xrf.Close:
		if s != nil {
			s.finish(ioEOF)
		}
		c.drop(f.SID)
	case xrf.Ping:
		_ = c.send(xrf.Frame{Type: xrf.Pong, SID: f.SID})
	case xrf.Pong:
		// keepalive reply: nothing to do
	}
}

var ioEOF = errors.New("tunnel: session closed")

type session struct {
	c        *Client
	sid      uint32
	target   string
	recv     chan []byte
	ready    chan struct{}
	closed   chan struct{}
	openOnce sync.Once
	doneOnce sync.Once
	openErr  error

	buf []byte // read-side reassembly, used by Read only

	mu            sync.Mutex
	readDeadline  time.Time
	writeDeadline time.Time
}

func newSession(c *Client, sid uint32, target string) *session {
	return &session{
		c:      c,
		sid:    sid,
		target: target,
		recv:   make(chan []byte, 256),
		ready:  make(chan struct{}),
		closed: make(chan struct{}),
	}
}

func (s *session) markOpened(err error) {
	s.openOnce.Do(func() {
		s.openErr = err
		close(s.ready)
	})
}

func (s *session) push(p []byte) {
	select {
	case <-s.closed:
		return
	default:
	}
	select {
	case s.recv <- p:
	case <-s.closed:
	default:
		// Buffer full: drop the tail rather than deadlocking the read loop.
	}
}

func (s *session) finish(err error) {
	s.markOpened(err)
	s.doneOnce.Do(func() { close(s.closed) })
}

func (s *session) Read(p []byte) (int, error) {
	for len(s.buf) == 0 {
		s.mu.Lock()
		dl := s.readDeadline
		s.mu.Unlock()

		if !dl.IsZero() {
			wait := time.Until(dl)
			if wait <= 0 {
				return 0, os.ErrDeadlineExceeded
			}
			timer := time.NewTimer(wait)
			select {
			case chunk, ok := <-s.recv:
				timer.Stop()
				if !ok {
					return 0, ioEOF
				}
				s.buf = append(s.buf[:0], chunk...)
			case <-s.closed:
				timer.Stop()
				return 0, ioEOF
			case <-timer.C:
				return 0, os.ErrDeadlineExceeded
			}
			continue
		}

		select {
		case chunk, ok := <-s.recv:
			if !ok {
				return 0, ioEOF
			}
			s.buf = append(s.buf[:0], chunk...)
		case <-s.closed:
			// Drain anything still buffered before reporting EOF.
			select {
			case chunk := <-s.recv:
				s.buf = append(s.buf[:0], chunk...)
			default:
				return 0, ioEOF
			}
		}
	}
	n := copy(p, s.buf)
	s.buf = s.buf[n:]
	return n, nil
}

func (s *session) Write(p []byte) (int, error) {
	select {
	case <-s.closed:
		return 0, ioEOF
	default:
	}
	if err := s.c.send(xrf.Frame{Type: xrf.Data, SID: s.sid, Payload: p}); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (s *session) Close() error {
	_ = s.c.send(xrf.Frame{Type: xrf.Close, SID: s.sid})
	s.finish(ioEOF)
	s.c.drop(s.sid)
	return nil
}

func (s *session) LocalAddr() net.Addr  { return tunnelAddr("local") }
func (s *session) RemoteAddr() net.Addr { return tunnelAddr(s.target) }
func (s *session) SetDeadline(t time.Time) error {
	s.mu.Lock()
	s.readDeadline = t
	s.writeDeadline = t
	s.mu.Unlock()
	return nil
}
func (s *session) SetReadDeadline(t time.Time) error {
	s.mu.Lock()
	s.readDeadline = t
	s.mu.Unlock()
	return nil
}
func (s *session) SetWriteDeadline(t time.Time) error {
	s.mu.Lock()
	s.writeDeadline = t
	s.mu.Unlock()
	return nil
}

type tunnelAddr string

func (a tunnelAddr) Network() string { return "azadnet" }
func (a tunnelAddr) String() string  { return string(a) }
