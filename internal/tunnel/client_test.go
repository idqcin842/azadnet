package tunnel

import (
	"bytes"
	"io"
	"sync"
	"testing"
	"time"

	"github.com/idqcin842/azadnet/internal/xcrypto"
	"github.com/idqcin842/azadnet/internal/xrf"
)

// memChan is an in-memory message channel with Close semantics.
type memChan struct {
	rd     chan []byte
	closed chan struct{}
	once   sync.Once
}

func newMemChan() *memChan {
	return &memChan{rd: make(chan []byte, 256), closed: make(chan struct{})}
}

func (m *memChan) Close() {
	m.once.Do(func() { close(m.closed) })
}

// joinedTransport reads worker->client frames from `down` and forwards
// client->worker frames into `up`.
type joinedTransport struct {
	up   *memChan
	down *memChan
}

func (j *joinedTransport) ReadMessage() ([]byte, error) {
	select {
	case b := <-j.down.rd:
		return b, nil
	case <-j.down.closed:
		return nil, io.EOF
	}
}

func (j *joinedTransport) WriteMessage(b []byte) error {
	select {
	case j.up.rd <- b:
		return nil
	case <-j.up.closed:
		return io.EOF
	}
}

func (j *joinedTransport) Close() error {
	j.up.Close()
	j.down.Close()
	return nil
}

// runEchoWorker emulates the worker: OPEN -> OK, DATA -> echo, CLOSE -> CLOSE,
// PING -> PONG.
func runEchoWorker(t *testing.T, up, down *memChan, psk []byte) *sync.WaitGroup {
	t.Helper()
	key := xcrypto.DeriveKey(psk, xcrypto.LabelFrame)
	wg := &sync.WaitGroup{}
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			select {
			case <-up.closed:
				return
			case msg := <-up.rd:
				plain, err := xcrypto.Open(key, msg)
				if err != nil {
					continue
				}
				frames, err := xrf.DecodeAll(plain)
				if err != nil {
					continue
				}
				for _, f := range frames {
					var out xrf.Frame
					switch f.Type {
					case xrf.Open:
						out = xrf.Frame{Type: xrf.Ok, SID: f.SID}
					case xrf.Data:
						out = xrf.Frame{Type: xrf.Data, SID: f.SID, Payload: f.Payload}
					case xrf.Close:
						out = xrf.Frame{Type: xrf.Close, SID: f.SID}
					case xrf.Ping:
						out = xrf.Frame{Type: xrf.Pong, SID: f.SID}
					default:
						continue
					}
					select {
					case down.rd <- xcrypto.Seal(key, xrf.Encode(nil, out)):
					case <-down.closed:
						return
					}
				}
			}
		}
	}()
	return wg
}

func newTestClient(t *testing.T, psk []byte) (*Client, *memChan, *memChan, *sync.WaitGroup) {
	t.Helper()
	up, down := newMemChan(), newMemChan()
	tr := &joinedTransport{up: up, down: down}
	wg := runEchoWorker(t, up, down, psk)
	c := New(tr, psk)
	t.Cleanup(func() {
		c.Close()
		up.Close()
		down.Close()
		wg.Wait()
	})
	return c, up, down, wg
}

func TestOpenEchoClose(t *testing.T) {
	psk := []byte("test-psk-1234")
	c, _, _, _ := newTestClient(t, psk)
	c.KeepAlive(50 * time.Millisecond)

	conn, err := c.Open("example.com:443")
	if err != nil {
		t.Fatalf("Open: %v", err)
	}

	payload := []byte("hello through the tunnel")
	if _, err := conn.Write(payload); err != nil {
		t.Fatalf("Write: %v", err)
	}
	buf := make([]byte, 64)
	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	n, err := conn.Read(buf)
	if err != nil {
		t.Fatalf("Read: %v", err)
	}
	if !bytes.Equal(buf[:n], payload) {
		t.Fatalf("echo mismatch: %q", buf[:n])
	}

	if err := conn.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
}

func TestOpenRejected(t *testing.T) {
	psk := []byte("reject-psk")
	up, down := newMemChan(), newMemChan()
	tr := &joinedTransport{up: up, down: down}
	key := xcrypto.DeriveKey(psk, xcrypto.LabelFrame)
	go func() {
		for {
			select {
			case <-up.closed:
				return
			case msg := <-up.rd:
				plain, err := xcrypto.Open(key, msg)
				if err != nil {
					continue
				}
				frames, _ := xrf.DecodeAll(plain)
				for _, f := range frames {
					if f.Type == xrf.Open {
						down.rd <- xcrypto.Seal(key, xrf.Encode(nil, xrf.Frame{Type: xrf.Err, SID: f.SID, Payload: []byte("port not allowed")}))
					}
				}
			}
		}
	}()
	c := New(tr, psk)
	_, err := c.Open("example.com:25")
	if err == nil {
		t.Fatal("expected open error")
	}
	c.Close()
	up.Close()
	down.Close()
}

func TestConcurrentSessions(t *testing.T) {
	psk := []byte("mux-psk")
	c, _, _, _ := newTestClient(t, psk)

	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(n int) {
			defer wg.Done()
			conn, err := c.Open("host:443")
			if err != nil {
				t.Errorf("open %d: %v", n, err)
				return
			}
			defer conn.Close()
			msg := []byte{byte(n), byte(n + 1)}
			if _, err := conn.Write(msg); err != nil {
				t.Errorf("write %d: %v", n, err)
				return
			}
			buf := make([]byte, 8)
			_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
			rn, err := conn.Read(buf)
			if err != nil || !bytes.Equal(buf[:rn], msg) {
				t.Errorf("session %d echo failed: n=%d err=%v", n, rn, err)
			}
		}(i)
	}
	wg.Wait()
}

func TestReadAfterCloseEOF(t *testing.T) {
	psk := []byte("eof-psk")
	c, _, _, _ := newTestClient(t, psk)
	conn, err := c.Open("host:80")
	if err != nil {
		t.Fatal(err)
	}
	_ = conn.Close()
	buf := make([]byte, 4)
	if _, err := conn.Read(buf); err == nil {
		t.Fatal("expected error after close")
	}
}
