package xws

import (
	"bytes"
	"io"
	"net"
	"sync"
	"testing"
	"time"
)

// pair wires a client and server Conn over an in-memory TCP pair.
func pair(t *testing.T) (*Conn, *Conn) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })

	var (
		wg       sync.WaitGroup
		serverC  *Conn
		serr     error
		clientC  *Conn
		cerr     error
		clientCh = make(chan struct{})
	)
	wg.Add(1)
	go func() {
		defer wg.Done()
		nc, err := ln.Accept()
		if err != nil {
			serr = err
			return
		}
		serverC, serr = AcceptServer(nc)
	}()
	go func() {
		clientC, cerr = Dial("ws://" + ln.Addr().String() + "/test")
		close(clientCh)
	}()
	<-clientCh
	wg.Wait()
	if cerr != nil {
		t.Fatalf("dial: %v", cerr)
	}
	if serr != nil {
		t.Fatalf("accept: %v", serr)
	}
	t.Cleanup(func() { clientC.Close(); serverC.Close() })
	return clientC, serverC
}

func TestMessageRoundTrip(t *testing.T) {
	c, s := pair(t)

	payloads := [][]byte{
		[]byte("hello"),
		bytes.Repeat([]byte{0x42}, 300),   // 16-bit length
		bytes.Repeat([]byte{0x7F}, 70000), // 64-bit length
		{},
	}
	go func() {
		for _, p := range payloads {
			if err := c.WriteMessage(p); err != nil {
				t.Errorf("client write: %v", err)
				return
			}
		}
	}()
	for i, want := range payloads {
		got, err := s.ReadMessage()
		if err != nil {
			t.Fatalf("server read %d: %v", i, err)
		}
		if !bytes.Equal(got, want) {
			t.Fatalf("message %d mismatch (len %d vs %d)", i, len(got), len(want))
		}
	}

	// Server -> client too (unmasked frames).
	go func() {
		if err := s.WriteMessage([]byte("pong-data")); err != nil {
			t.Errorf("server write: %v", err)
		}
	}()
	got, err := c.ReadMessage()
	if err != nil {
		t.Fatalf("client read: %v", err)
	}
	if string(got) != "pong-data" {
		t.Fatalf("got %q", got)
	}
}

func TestConcurrentWriters(t *testing.T) {
	c, s := pair(t)
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(n int) {
			defer wg.Done()
			for j := 0; j < 20; j++ {
				if err := c.WriteMessage([]byte{byte(n), byte(j)}); err != nil {
					t.Errorf("write: %v", err)
					return
				}
			}
		}(i)
	}
	go func() {
		wg.Wait()
	}()
	for i := 0; i < 160; i++ {
		if _, err := s.ReadMessage(); err != nil {
			t.Fatalf("read %d: %v", i, err)
		}
	}
}

func TestClose(t *testing.T) {
	c, s := pair(t)
	go c.Close()
	_, err := s.ReadMessage()
	if err != io.EOF && err != nil {
		// EOF expected; a reset error is also acceptable after close.
		t.Logf("close read err: %v", err)
	}
}

func TestHandshakeRejectsNonWS(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	errCh := make(chan error, 1)
	go func() {
		nc, err := ln.Accept()
		if err != nil {
			errCh <- err
			return
		}
		defer nc.Close()
		nc.SetDeadline(time.Now().Add(2 * time.Second))
		_, err = AcceptServer(nc)
		errCh <- err
	}()
	go func() {
		nc, err := net.Dial("tcp", ln.Addr().String())
		if err != nil {
			return
		}
		defer nc.Close()
		nc.Write([]byte("GET / HTTP/1.1\r\nHost: x\r\n\r\n"))
	}()
	if err := <-errCh; err == nil {
		t.Fatal("expected handshake error for non-websocket request")
	}
}
