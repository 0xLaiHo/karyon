package karyon

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/sha1"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
)

const wsMagicGUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

// PtySession is a zero-dependency stdlib RFC 6455 WebSocket client session for interactive
// Karyon Capsule PTY endpoints (/v1/capsules/{id}/pty).
type PtySession struct {
	conn net.Conn
	br   *bufio.Reader
	wmu  sync.Mutex
}

// OpenPty dials /v1/capsules/{id}/pty over RFC 6455 WebSocket with automatic failover across
// configured BaseURLs (CGO_ENABLED=0, zero third-party dependencies).
func (c *Client) OpenPty(ctx context.Context, capsuleID string, command []string, cols, rows uint16) (*PtySession, error) {
	if cols == 0 {
		cols = 80
	}
	if rows == 0 {
		rows = 24
	}
	seeds := c.seeds()
	c.seedMu.RLock()
	start := c.activeSeed % len(seeds)
	c.seedMu.RUnlock()

	q := url.Values{}
	q.Set("cols", strconv.Itoa(int(cols)))
	q.Set("rows", strconv.Itoa(int(rows)))
	if len(command) > 0 {
		if raw, err := json.Marshal(command); err == nil {
			q.Set("cmd", string(raw))
		}
	}
	path := "/v1/capsules/" + url.PathEscape(capsuleID) + "/pty?" + q.Encode()

	var lastErr error
	for off := 0; off < len(seeds); off++ {
		idx := (start + off) % len(seeds)
		sess, err := c.dialWebSocket(ctx, seeds[idx], path)
		if err == nil {
			c.setActiveSeed(idx)
			return sess, nil
		}
		lastErr = err
		c.setActiveSeed((idx + 1) % len(seeds))
	}
	return nil, fmt.Errorf("open PTY across %d server seeds failed: %w", len(seeds), lastErr)
}

func (c *Client) dialWebSocket(ctx context.Context, base, pathAndQuery string) (*PtySession, error) {
	u, err := url.Parse(base + pathAndQuery)
	if err != nil {
		return nil, err
	}
	useTLS := u.Scheme == "https" || u.Scheme == "wss"
	host := u.Host
	if !strings.Contains(host, ":") {
		if useTLS {
			host += ":443"
		} else {
			host += ":80"
		}
	}

	var d net.Dialer
	conn, err := d.DialContext(ctx, "tcp", host)
	if err != nil {
		return nil, err
	}
	if useTLS {
		tlsConn := tls.Client(conn, &tls.Config{ServerName: u.Hostname()})
		if err := tlsConn.HandshakeContext(ctx); err != nil {
			_ = conn.Close()
			return nil, err
		}
		conn = tlsConn
	}

	keyRaw := make([]byte, 16)
	if _, err := io.ReadFull(rand.Reader, keyRaw); err != nil {
		_ = conn.Close()
		return nil, err
	}
	secKey := base64.StdEncoding.EncodeToString(keyRaw)

	var reqBuf strings.Builder
	fmt.Fprintf(&reqBuf, "GET %s HTTP/1.1\r\n", u.RequestURI())
	fmt.Fprintf(&reqBuf, "Host: %s\r\n", u.Host)
	reqBuf.WriteString("Upgrade: websocket\r\n")
	reqBuf.WriteString("Connection: Upgrade\r\n")
	fmt.Fprintf(&reqBuf, "Sec-WebSocket-Key: %s\r\n", secKey)
	reqBuf.WriteString("Sec-WebSocket-Version: 13\r\n")
	if c.Namespace != "" {
		fmt.Fprintf(&reqBuf, "X-Karyon-Namespace: %s\r\n", c.Namespace)
	}
	if c.APIKey != "" {
		fmt.Fprintf(&reqBuf, "Authorization: Bearer %s\r\n", c.APIKey)
	}
	if c.Traceparent != "" {
		fmt.Fprintf(&reqBuf, "traceparent: %s\r\n", c.Traceparent)
	}
	reqBuf.WriteString("\r\n")

	if _, err := conn.Write([]byte(reqBuf.String())); err != nil {
		_ = conn.Close()
		return nil, err
	}

	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodGet})
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	if resp.StatusCode != http.StatusSwitchingProtocols {
		_ = conn.Close()
		return nil, &APIError{StatusCode: resp.StatusCode, Message: "websocket upgrade rejected"}
	}
	h := sha1.Sum([]byte(secKey + wsMagicGUID))
	expectedAccept := base64.StdEncoding.EncodeToString(h[:])
	if resp.Header.Get("Sec-WebSocket-Accept") != expectedAccept {
		_ = conn.Close()
		return nil, errors.New("invalid Sec-WebSocket-Accept header")
	}

	return &PtySession{conn: conn, br: br}, nil
}

func (p *PtySession) writeFrame(opcode byte, payload []byte) error {
	p.wmu.Lock()
	defer p.wmu.Unlock()

	var mask [4]byte
	if _, err := io.ReadFull(rand.Reader, mask[:]); err != nil {
		return err
	}
	hdr := make([]byte, 0, 14)
	hdr = append(hdr, 0x80|opcode)
	n := len(payload)
	switch {
	case n < 126:
		hdr = append(hdr, 0x80|byte(n))
	case n <= 65535:
		hdr = append(hdr, 0x80|126, byte(n>>8), byte(n))
	default:
		var lenBuf [8]byte
		binary.BigEndian.PutUint64(lenBuf[:], uint64(n))
		hdr = append(hdr, 0x80|127)
		hdr = append(hdr, lenBuf[:]...)
	}
	hdr = append(hdr, mask[:]...)

	masked := make([]byte, n)
	for i := 0; i < n; i++ {
		masked[i] = payload[i] ^ mask[i%4]
	}
	if _, err := p.conn.Write(hdr); err != nil {
		return err
	}
	if n > 0 {
		if _, err := p.conn.Write(masked); err != nil {
			return err
		}
	}
	return nil
}

// Write sends raw stdin bytes over a masked WebSocket binary frame.
func (p *PtySession) Write(data []byte) error {
	return p.writeFrame(0x2, data)
}

// Resize sends a JSON TIOCSWINSZ resize control frame over a masked WebSocket text frame.
func (p *PtySession) Resize(cols, rows uint16) error {
	raw, err := json.Marshal(map[string]any{
		"type": "resize",
		"cols": cols,
		"rows": rows,
	})
	if err != nil {
		return err
	}
	return p.writeFrame(0x1, raw)
}

// Read returns the next output payload chunk from the PTY WebSocket (io.EOF on close).
func (p *PtySession) Read() ([]byte, error) {
	for {
		var hdr [2]byte
		if _, err := io.ReadFull(p.br, hdr[:]); err != nil {
			return nil, err
		}
		opcode := hdr[0] & 0x0f
		masked := (hdr[1] & 0x80) != 0
		plen := uint64(hdr[1] & 0x7f)
		switch plen {
		case 126:
			var ext [2]byte
			if _, err := io.ReadFull(p.br, ext[:]); err != nil {
				return nil, err
			}
			plen = uint64(binary.BigEndian.Uint16(ext[:]))
		case 127:
			var ext [8]byte
			if _, err := io.ReadFull(p.br, ext[:]); err != nil {
				return nil, err
			}
			plen = binary.BigEndian.Uint64(ext[:])
		}
		var mask [4]byte
		if masked {
			if _, err := io.ReadFull(p.br, mask[:]); err != nil {
				return nil, err
			}
		}
		payload := make([]byte, plen)
		if plen > 0 {
			if _, err := io.ReadFull(p.br, payload); err != nil {
				return nil, err
			}
		}
		if masked {
			for i := range payload {
				payload[i] ^= mask[i%4]
			}
		}
		switch opcode {
		case 0x1, 0x2:
			return payload, nil
		case 0x8:
			return nil, io.EOF
		case 0x9: // Ping -> reply Pong
			_ = p.writeFrame(0xA, payload)
		}
	}
}

// Close sends a WebSocket close frame and closes the underlying socket.
func (p *PtySession) Close() error {
	_ = p.writeFrame(0x8, nil)
	return p.conn.Close()
}
