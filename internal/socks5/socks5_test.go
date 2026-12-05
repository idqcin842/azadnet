package socks5

import (
	"bytes"
	"io"
	"net"
	"testing"
	"time"
)

// echoTarget is a trivial TCP echo server used as the dial target.
func echoTarget(t *testing.T) (addr string, stop func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				io.Copy(c, c)
			}()
		}
	}()
	return ln.Addr().String(), func() { ln.Close() }
}

func TestSocks5ConnectEcho(t *testing.T) {
	targetAddr, stopTarget := echoTarget(t)
	defer stopTarget()
	host, portStr, _ := net.SplitHostPort(targetAddr)
	port := 0
	for _, ch := range portStr {
		port = port*10 + int(ch-'0')
	}

	// The Dial function "reaches" the target directly (no tunnel in this test).
	dialed := make(chan string, 1)
	srv := &Server{Dial: func(target string) (net.Conn, error) {
		dialed <- target
		return net.Dial("tcp", targetAddr)
	}}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go srv.Serve(ln)

	conn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))

	if err := Handshake(conn, host, port); err != nil {
		t.Fatalf("handshake: %v", err)
	}

	payload := []byte("hello socks5")
	if _, err := conn.Write(payload); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, len(payload))
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatalf("read echo: %v", err)
	}
	if !bytes.Equal(buf, payload) {
		t.Fatalf("echo mismatch: %q", buf)
	}

	select {
	case got := <-dialed:
		want := net.JoinHostPort(host, portStr)
		if got != want {
			t.Fatalf("dialed %q, want %q", got, want)
		}
	default:
		t.Fatal("dial not called")
	}
}

func TestSocks5UnsupportedCommand(t *testing.T) {
	srv := &Server{Dial: func(string) (net.Conn, error) {
		t.Error("dial must not be called for BIND")
		return nil, nil
	}}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go srv.Serve(ln)

	conn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))

	if _, err := conn.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		t.Fatal(err)
	}
	reply := make([]byte, 2)
	if _, err := io.ReadFull(conn, reply); err != nil {
		t.Fatal(err)
	}
	// BIND (cmd 2) request
	if _, err := conn.Write([]byte{0x05, 0x02, 0x00, 0x01, 1, 2, 3, 4, 0, 80}); err != nil {
		t.Fatal(err)
	}
	resp := make([]byte, 10)
	if _, err := io.ReadFull(conn, resp); err != nil {
		t.Fatal(err)
	}
	if resp[1] != repCmdUnsup {
		t.Fatalf("code=%d, want %d", resp[1], repCmdUnsup)
	}
}
