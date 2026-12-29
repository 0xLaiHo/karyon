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
	"time"
)

const wsMagicGUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

// PtySession is an interactive Capsule PTY over WebSocket.
type PtySession struct{ *webSocket }

// PortForwardSession is a raw TCP tunnel carried in binary WebSocket messages.
type PortForwardSession struct{ *webSocket }

type webSocket struct {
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
	q := url.Values{"cols": {strconv.Itoa(int(cols))}, "rows": {strconv.Itoa(int(rows))}}
	if len(command) > 0 {
		raw, err := json.Marshal(command)
		if err != nil {
			return nil, err
		}
		q.Set("cmd", string(raw))
	}
	path := "/v1/capsules/" + url.PathEscape(capsuleID) + "/pty?" + q.Encode()
	ws, err := c.openWebSocket(ctx, path)
	if err != nil {
		return nil, err
	}
	return &PtySession{ws}, nil
}

// OpenPtyWithClusterCA is equivalent to OpenPty. Both use the REST client's trust roots.
func (c *Client) OpenPtyWithClusterCA(ctx context.Context, capsuleID string, command []string, cols, rows uint16) (*PtySession, error) {
	return c.OpenPty(ctx, capsuleID, command, cols, rows)
}

// OpenPortForward opens a TCP tunnel to remotePort in the Capsule. Only the
// WebSocket handshake can fail over. Tunnel bytes are never replayed.
func (c *Client) OpenPortForward(ctx context.Context, capsuleID string, remotePort uint16) (*PortForwardSession, error) {
	if remotePort == 0 {
		return nil, &APIError{StatusCode: http.StatusBadRequest, Message: "port must be >= 1"}
	}
	path := "/v1/capsules/" + url.PathEscape(capsuleID) + "/port-forward?port=" + strconv.Itoa(int(remotePort))
	ws, err := c.openWebSocket(ctx, path)
	if err != nil {
		return nil, err
	}
	return &PortForwardSession{ws}, nil
}

func (c *Client) openWebSocket(ctx context.Context, path string) (*webSocket, error) {
	ws := new(webSocket)
	resp, err := c.withSeedRetries(ctx, func(base string) (*http.Request, error) {
		req, err := c.newRequestOnBase(ctx, base, http.MethodGet, path, nil)
		if err != nil {
			return nil, err
		}
		switch req.URL.Scheme {
		case "http", "https", "ws", "wss":
			return req, nil
		default:
			return nil, fmt.Errorf("unsupported WebSocket URL scheme %q", req.URL.Scheme)
		}
	}, func(req *http.Request, deadline time.Time, retry bool) (*http.Response, error) {
		// Bound only the handshake. The established session lives until Close.
		if retry {
			dialCtx, cancel := context.WithDeadline(ctx, deadline)
			defer cancel()
			req = req.WithContext(dialCtx)
		} else if c.HTTPClient.Timeout > 0 {
			dialCtx, cancel := context.WithTimeout(ctx, c.HTTPClient.Timeout)
			defer cancel()
			req = req.WithContext(dialCtx)
		}
		return c.dialWebSocket(req, ws)
	})
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusSwitchingProtocols {
		return nil, &APIError{StatusCode: resp.StatusCode, Message: "websocket upgrade rejected"}
	}
	return ws, nil
}

func (c *Client) dialWebSocket(req *http.Request, ws *webSocket) (*http.Response, error) {
	ctx := req.Context()
	u := req.URL
	var dialer net.Dialer
	var conn net.Conn
	var err error
	switch u.Scheme {
	case "https", "wss":
		cfg := &tls.Config{}
		if tr, ok := c.HTTPClient.Transport.(*http.Transport); ok && tr.TLSClientConfig != nil {
			cfg = tr.TLSClientConfig.Clone()
		}
		cfg.ServerName = u.Hostname()
		cfg.NextProtos = []string{"http/1.1"}
		port := u.Port()
		if port == "" {
			port = "443"
		}
		d := tls.Dialer{NetDialer: &dialer, Config: cfg}
		conn, err = d.DialContext(ctx, "tcp", net.JoinHostPort(u.Hostname(), port))
	case "http", "ws":
		port := u.Port()
		if port == "" {
			port = "80"
		}
		conn, err = dialer.DialContext(ctx, "tcp", net.JoinHostPort(u.Hostname(), port))
	}
	if err != nil {
		return nil, err
	}
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	upgraded := false
	defer func() {
		if !upgraded {
			_ = conn.Close()
		}
	}()
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return nil, err
	}
	key := base64.StdEncoding.EncodeToString(nonce[:])
	req.Header.Set("Connection", "Upgrade")
	req.Header.Set("Upgrade", "websocket")
	req.Header.Set("Sec-WebSocket-Key", key)
	req.Header.Set("Sec-WebSocket-Version", "13")
	if err := req.Write(conn); err != nil {
		return nil, err
	}
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusSwitchingProtocols {
		// Keep the response headers for the shared Retry-After policy.
		if isRetryableStatus(resp.StatusCode) {
			return resp, nil
		}
		return resp, &APIError{StatusCode: resp.StatusCode, Message: "websocket upgrade rejected"}
	}
	h := sha1.Sum([]byte(key + wsMagicGUID))
	hasUpgrade := false
	for _, token := range strings.Split(strings.Join(resp.Header.Values("Connection"), ","), ",") {
		if strings.EqualFold(strings.TrimSpace(token), "upgrade") {
			hasUpgrade = true
		}
	}
	if !hasUpgrade || !strings.EqualFold(resp.Header.Get("Upgrade"), "websocket") ||
		resp.Header.Get("Sec-WebSocket-Accept") != base64.StdEncoding.EncodeToString(h[:]) {
		return resp, errors.New("invalid websocket upgrade response")
	}
	if !stop() {
		return nil, ctx.Err()
	}
	upgraded = true
	ws.conn, ws.br = conn, br
	return resp, nil
}

func (p *webSocket) writeFrame(opcode byte, payload []byte) error {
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

// Write sends raw bytes over a masked WebSocket binary frame.
func (p *webSocket) Write(data []byte) error {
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

// Read returns the next binary or text PTY message, or io.EOF on close.
func (p *PtySession) Read() ([]byte, error) {
	return p.readMessage(true)
}

// Read returns the next binary tunnel message, or io.EOF on close.
func (p *PortForwardSession) Read() ([]byte, error) {
	return p.readMessage(false)
}

func (p *webSocket) readMessage(allowText bool) ([]byte, error) {
	var message []byte
	var fragmented bool
	for {
		var hdr [2]byte
		if _, err := io.ReadFull(p.br, hdr[:]); err != nil {
			return nil, err
		}
		final := hdr[0]&0x80 != 0
		opcode := hdr[0] & 0x0f
		plen := uint64(hdr[1] & 0x7f)
		// No extensions are negotiated, and only clients may mask frames.
		if hdr[0]&0x70 != 0 || hdr[1]&0x80 != 0 || (opcode >= 8 && (!final || plen > 125)) {
			return nil, errors.New("invalid WebSocket frame")
		}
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
		// Bound allocation even when a peer supplies a 64-bit frame length.
		const maxMessageSize = 64 << 20
		if plen > maxMessageSize || (opcode < 8 && len(message)+int(plen) > maxMessageSize) {
			return nil, errors.New("WebSocket message exceeds 64 MiB")
		}
		payload := make([]byte, plen)
		if _, err := io.ReadFull(p.br, payload); err != nil {
			return nil, err
		}
		switch opcode {
		case 0x0, 0x1, 0x2:
			if (opcode == 0) != fragmented {
				return nil, errors.New("invalid WebSocket continuation")
			}
			if opcode == 0x1 && !allowText {
				return nil, errors.New("expected a binary port-forward frame")
			}
			if fragmented {
				message = append(message, payload...)
			} else {
				message = payload
			}
			if final {
				return message, nil
			}
			fragmented = true
		case 0x8:
			return nil, io.EOF
		case 0x9: // Ping -> reply Pong, including between fragments.
			if err := p.writeFrame(0xA, payload); err != nil {
				return nil, err
			}
		case 0xA:
			continue
		default:
			return nil, errors.New("unknown WebSocket opcode")
		}
	}
}

// Close sends a WebSocket close frame and closes the underlying socket.
func (p *webSocket) Close() error {
	_ = p.writeFrame(0x8, nil)
	return p.conn.Close()
}
