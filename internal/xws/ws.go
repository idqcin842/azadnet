// Package xws is a minimal, dependency-free WebSocket client/server codec
// implementing RFC 6455 for the AzadNet tunnel transport. Only the subset the
// tunnel needs is implemented: binary messages, ping/pong, and close.
package xws

import (
	"bufio"
	"crypto/rand"
	"crypto/sha1"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const wsGUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

const (
	opContinuation = 0x0
	opBinary       = 0x2
	opClose        = 0x8
	opPing         = 0x9
	opPong         = 0xA
)

// MaxMessage bounds a single WebSocket message (1 MiB).
const MaxMessage = 1 << 20

// Conn is a message-oriented WebSocket connection.
type Conn struct {
	nc      net.Conn
	br      *bufio.Reader
	client  bool          // clients must mask outbound frames
	writeMu chan struct{} // serializes writes (1-slot mutex)
}

func newConn(nc net.Conn, br *bufio.Reader, client bool) *Conn {
	c := &Conn{nc: nc, br: br, client: client, writeMu: make(chan struct{}, 1)}
	c.writeMu <- struct{}{}
	return c
}

func acceptKey(key string) string {
	sum := sha1.Sum([]byte(key + wsGUID))
	return base64.StdEncoding.EncodeToString(sum[:])
}

// Dial opens a client connection to a ws:// or wss:// URL.
func Dial(rawURL string) (*Conn, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, err
	}
	var nc net.Conn
	switch u.Scheme {
	case "wss", "https":
		host := u.Host
		if !strings.Contains(host, ":") {
			host += ":443"
		}
		nc, err = tls.Dial("tcp", host, &tls.Config{
			ServerName: u.Hostname(),
			MinVersion: tls.VersionTLS12,
		})
	case "ws", "http":
		host := u.Host
		if !strings.Contains(host, ":") {
			host += ":80"
		}
		nc, err = net.DialTimeout("tcp", host, 20*time.Second)
	default:
		return nil, fmt.Errorf("xws: unsupported scheme %q", u.Scheme)
	}
	if err != nil {
		return nil, err
	}

	keyBytes := make([]byte, 16)
	if _, err := rand.Read(keyBytes); err != nil {
		nc.Close()
		return nil, err
	}
	key := base64.StdEncoding.EncodeToString(keyBytes)

	path := u.RequestURI()
	if path == "" {
		path = "/"
	}
	var sb strings.Builder
	fmt.Fprintf(&sb, "GET %s HTTP/1.1\r\n", path)
	fmt.Fprintf(&sb, "Host: %s\r\n", u.Host)
	sb.WriteString("Upgrade: websocket\r\nConnection: Upgrade\r\n")
	fmt.Fprintf(&sb, "Sec-WebSocket-Key: %s\r\n", key)
	sb.WriteString("Sec-WebSocket-Version: 13\r\nUser-Agent: azadnet\r\n")
	// Extra headers (e.g. auth) may be embedded by the caller via the URL query
	// or the Headers field of DialOptions; keep the base handshake simple.
	sb.WriteString("\r\n")

	nc.SetDeadline(time.Now().Add(20 * time.Second))
	if _, err := nc.Write([]byte(sb.String())); err != nil {
		nc.Close()
		return nil, err
	}
	br := bufio.NewReader(nc)
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		nc.Close()
		return nil, err
	}
	if resp.StatusCode != http.StatusSwitchingProtocols {
		nc.Close()
		return nil, fmt.Errorf("xws: handshake status %d", resp.StatusCode)
	}
	if resp.Header.Get("Sec-WebSocket-Accept") != acceptKey(key) {
		nc.Close()
		return nil, errors.New("xws: bad Sec-WebSocket-Accept")
	}
	nc.SetDeadline(time.Time{})
	return newConn(nc, br, true), nil
}

// AcceptServer performs the server half of the handshake on a raw connection.
// It is used by tests and the in-process mock worker.
func AcceptServer(nc net.Conn) (*Conn, error) {
	return AcceptServerBuffered(nc, bufio.NewReader(nc))
}

// AcceptServerBuffered is like AcceptServer but reuses an existing buffered
// reader (e.g. from an http.Hijacker) so no pipelined bytes are lost.
func AcceptServerBuffered(nc net.Conn, br *bufio.Reader) (*Conn, error) {
	req, err := http.ReadRequest(br)
	if err != nil {
		return nil, err
	}
	return AcceptServerFromRequest(nc, br, req)
}

// AcceptServerFromRequest completes the server handshake for an upgrade
// request that has already been parsed (e.g. inside an http.Handler).
func AcceptServerFromRequest(nc net.Conn, br *bufio.Reader, req *http.Request) (*Conn, error) {
	if !strings.EqualFold(req.Header.Get("Upgrade"), "websocket") {
		return nil, errors.New("xws: not a websocket upgrade")
	}
	key := req.Header.Get("Sec-WebSocket-Key")
	if key == "" {
		return nil, errors.New("xws: missing Sec-WebSocket-Key")
	}
	var sb strings.Builder
	sb.WriteString("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n")
	fmt.Fprintf(&sb, "Sec-WebSocket-Accept: %s\r\n\r\n", acceptKey(key))
	if _, err := nc.Write([]byte(sb.String())); err != nil {
		return nil, err
	}
	return newConn(nc, br, false), nil
}

// WriteMessage sends one binary message.
func (c *Conn) WriteMessage(payload []byte) error {
	return c.writeFrame(opBinary, payload)
}

func (c *Conn) writeFrame(opcode byte, payload []byte) error {
	<-c.writeMu
	defer func() { c.writeMu <- struct{}{} }()

	l := len(payload)
	var hdr [14]byte
	hdr[0] = 0x80 | opcode // FIN + opcode
	maskBit := byte(0)
	if c.client {
		maskBit = 0x80
	}
	n := 2
	switch {
	case l < 126:
		hdr[1] = maskBit | byte(l)
	case l < 65536:
		hdr[1] = maskBit | 126
		binary.BigEndian.PutUint16(hdr[2:], uint16(l))
		n = 4
	default:
		hdr[1] = maskBit | 127
		binary.BigEndian.PutUint64(hdr[2:], uint64(l))
		n = 10
	}
	var mask [4]byte
	if c.client {
		if _, err := rand.Read(mask[:]); err != nil {
			return err
		}
		copy(hdr[n:], mask[:])
		n += 4
	}
	buf := make([]byte, n+l)
	copy(buf, hdr[:n])
	copy(buf[n:], payload)
	if c.client {
		for i := 0; i < l; i++ {
			buf[n+i] ^= mask[i&3]
		}
	}
	_, err := c.nc.Write(buf)
	return err
}

// ReadMessage returns the next binary message. Control frames are handled
// transparently. Close returns io.EOF.
func (c *Conn) ReadMessage() ([]byte, error) {
	var msg []byte
	for {
		var h [2]byte
		if _, err := io.ReadFull(c.br, h[:]); err != nil {
			return nil, err
		}
		fin := h[0]&0x80 != 0
		opcode := h[0] & 0x0F
		masked := h[1]&0x80 != 0
		length := uint64(h[1] & 0x7F)
		switch length {
		case 126:
			var ext [2]byte
			if _, err := io.ReadFull(c.br, ext[:]); err != nil {
				return nil, err
			}
			length = uint64(binary.BigEndian.Uint16(ext[:]))
		case 127:
			var ext [8]byte
			if _, err := io.ReadFull(c.br, ext[:]); err != nil {
				return nil, err
			}
			length = binary.BigEndian.Uint64(ext[:])
		}
		if length > MaxMessage {
			return nil, errors.New("xws: message too large")
		}
		var mask [4]byte
		if masked {
			if _, err := io.ReadFull(c.br, mask[:]); err != nil {
				return nil, err
			}
		}
		payload := make([]byte, length)
		if _, err := io.ReadFull(c.br, payload); err != nil {
			return nil, err
		}
		if masked {
			for i := range payload {
				payload[i] ^= mask[i&3]
			}
		}
		switch opcode {
		case opPing:
			_ = c.writeFrame(opPong, payload)
			continue
		case opPong:
			continue
		case opClose:
			_ = c.writeFrame(opClose, nil)
			return nil, io.EOF
		case opBinary, opContinuation:
			msg = append(msg, payload...)
			if fin {
				return msg, nil
			}
		default:
			return nil, fmt.Errorf("xws: unsupported opcode %d", opcode)
		}
	}
}

// Close sends a close frame and closes the underlying connection.
func (c *Conn) Close() error {
	_ = c.writeFrame(opClose, nil)
	return c.nc.Close()
}
