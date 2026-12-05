// Package socks5 implements a small SOCKS5 (RFC 1928) server that forwards
// CONNECT requests through an AzadNet tunnel dialer.
package socks5

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"sync"
)

// DialFunc opens a byte stream to target ("host:port").
type DialFunc func(target string) (net.Conn, error)

// Server accepts SOCKS5 connections and dials targets through Dial.
type Server struct {
	Dial DialFunc
	Log  func(format string, args ...any)
}

func (s *Server) logf(format string, args ...any) {
	if s.Log != nil {
		s.Log(format, args...)
	}
}

// Serve runs the accept loop until ln is closed.
func (s *Server) Serve(ln net.Listener) error {
	for {
		c, err := ln.Accept()
		if err != nil {
			return err
		}
		go s.handle(c)
	}
}

const (
	socksVersion = 0x05
	authNone     = 0x00
	authNoAccept = 0xFF
	cmdConnect   = 0x01
	atypIPv4     = 0x01
	atypDomain   = 0x03
	atypIPv6     = 0x04
	repSuccess   = 0x00
	repFailure   = 0x01
	repCmdUnsup  = 0x07
	repAddrUnsup = 0x08
)

func (s *Server) handle(conn net.Conn) {
	defer conn.Close()

	// Greeting: VER NMETHODS METHODS...
	head := make([]byte, 2)
	if _, err := io.ReadFull(conn, head); err != nil {
		return
	}
	if head[0] != socksVersion {
		return
	}
	methods := make([]byte, head[1])
	if _, err := io.ReadFull(conn, methods); err != nil {
		return
	}
	if _, err := conn.Write([]byte{socksVersion, authNone}); err != nil {
		return
	}

	// Request: VER CMD RSV ATYP ADDR PORT
	req := make([]byte, 4)
	if _, err := io.ReadFull(conn, req); err != nil {
		return
	}
	if req[0] != socksVersion || req[2] != 0x00 {
		return
	}

	var host string
	switch req[3] {
	case atypIPv4:
		addr := make([]byte, 4)
		if _, err := io.ReadFull(conn, addr); err != nil {
			return
		}
		host = net.IP(addr).String()
	case atypDomain:
		l := make([]byte, 1)
		if _, err := io.ReadFull(conn, l); err != nil {
			return
		}
		name := make([]byte, l[0])
		if _, err := io.ReadFull(conn, name); err != nil {
			return
		}
		host = string(name)
	case atypIPv6:
		addr := make([]byte, 16)
		if _, err := io.ReadFull(conn, addr); err != nil {
			return
		}
		host = net.IP(addr).String()
	default:
		s.reply(conn, repAddrUnsup)
		return
	}
	portB := make([]byte, 2)
	if _, err := io.ReadFull(conn, portB); err != nil {
		return
	}
	port := binary.BigEndian.Uint16(portB)
	target := net.JoinHostPort(host, strconv.Itoa(int(port)))

	if req[1] != cmdConnect {
		s.reply(conn, repCmdUnsup)
		return
	}

	rc, err := s.Dial(target)
	if err != nil {
		s.logf("socks5: dial %s: %v", target, err)
		s.reply(conn, repFailure)
		return
	}
	defer rc.Close()
	if err := s.reply(conn, repSuccess); err != nil {
		return
	}
	s.logf("socks5: connected %s", target)
	relay(conn, rc)
}

func (s *Server) reply(conn net.Conn, rep byte) error {
	_, err := conn.Write([]byte{socksVersion, rep, 0x00, atypIPv4, 0, 0, 0, 0, 0, 0})
	return err
}

// relay copies bytes both ways until either side closes.
func relay(a, b net.Conn) {
	var wg sync.WaitGroup
	wg.Add(2)
	cp := func(dst, src net.Conn) {
		defer wg.Done()
		_, _ = io.Copy(dst, src)
		type closeWriter interface{ CloseWrite() error }
		if cw, ok := dst.(closeWriter); ok {
			_ = cw.CloseWrite()
		}
	}
	go cp(a, b)
	go cp(b, a)
	wg.Wait()
}

// Handshake performs the client side of SOCKS5 on conn (used by tests).
func Handshake(conn net.Conn, host string, port int) error {
	if _, err := conn.Write([]byte{socksVersion, 1, authNone}); err != nil {
		return err
	}
	reply := make([]byte, 2)
	if _, err := io.ReadFull(conn, reply); err != nil {
		return err
	}
	if reply[1] != authNone {
		return errors.New("socks5: auth not accepted")
	}
	req := []byte{socksVersion, cmdConnect, 0, atypDomain, byte(len(host))}
	req = append(req, host...)
	var pb [2]byte
	binary.BigEndian.PutUint16(pb[:], uint16(port))
	req = append(req, pb[:]...)
	if _, err := conn.Write(req); err != nil {
		return err
	}
	resp := make([]byte, 10)
	if _, err := io.ReadFull(conn, resp); err != nil {
		return err
	}
	if resp[1] != repSuccess {
		return fmt.Errorf("socks5: connect refused code %d", resp[1])
	}
	return nil
}
