package karyon_test

import (
	"bytes"
	"context"
	"crypto/sha1"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	karyon "github.com/karyon-sh/karyon-go"
)

func TestPortForwardBinaryEchoAcrossElection(t *testing.T) {
	fx := loadScenarioParity(t).PortForward
	if fx.FrameType != "binary" || len(fx.PayloadBytes) == 0 {
		t.Fatal("missing binary port-forward fixture")
	}
	var failures, attempts atomic.Int32
	first := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		failures.Add(1)
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer first.Close()
	done := make(chan struct{})
	second := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if attempts.Add(1) == 1 {
			// The leader becomes available on the second sweep.
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		defer close(done)
		if r.Method != fx.Method || r.URL.RequestURI() != fx.Path || r.Header.Get("Upgrade") != fx.Upgrade ||
			r.Header.Get("Connection") != "Upgrade" || r.Header.Get("Sec-WebSocket-Version") != "13" ||
			r.Header.Get("X-Karyon-Namespace") != "team-sdk" || r.Header.Get("Authorization") != "Bearer token" ||
			r.Header.Get("traceparent") != "trace" {
			t.Errorf("unexpected upgrade: %s %s %v", r.Method, r.URL, r.Header)
		}
		conn, rw, err := w.(http.Hijacker).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		h := sha1.Sum([]byte(r.Header.Get("Sec-WebSocket-Key") + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
		fmt.Fprintf(rw, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: %s\r\n\r\n", base64.StdEncoding.EncodeToString(h[:]))
		if err := rw.Flush(); err != nil {
			t.Error(err)
			return
		}
		if header, err := rw.Peek(2); err != nil || header[0] != 0x82 || header[1]&0x80 == 0 {
			t.Errorf("expected masked binary frame: header=%x, err=%v", header, err)
			return
		}
		_, payload, err := readMockWsFrame(rw.Reader)
		if err != nil || !bytes.Equal(payload, fx.PayloadBytes) {
			t.Errorf("tunnel payload = %x, err=%v", payload, err)
			return
		}
		// Echo a fragmented binary message with an interleaved ping.
		_, _ = conn.Write([]byte{0x02, 1, payload[0]})
		_ = writeMockWsFrame(conn, 0x9, []byte("ping"))
		_ = writeMockWsFrame(conn, 0x0, payload[1:])
		if op, data, err := readMockWsFrame(rw.Reader); err != nil || op != 0xA || string(data) != "ping" {
			t.Errorf("pong: opcode=%d, data=%x, err=%v", op, data, err)
			return
		}
		_ = writeMockWsFrame(conn, 0x1, []byte("not binary"))
		if op, _, err := readMockWsFrame(rw.Reader); err != nil || op != 0x8 {
			t.Errorf("close: opcode=%d, err=%v", op, err)
		}
	}))
	defer second.Close()
	client := karyon.NewFailoverClient([]string{first.URL, second.URL}, "token", "team-sdk",
		karyon.WithTraceparent("trace"), karyon.WithClusterCAPEM(second.Certificate().Raw))
	session, err := client.OpenPortForward(context.Background(), "cap_child_1", 8080)
	if err != nil {
		t.Fatal(err)
	}
	if failures.Load() != 2 || attempts.Load() != 2 || client.ActiveBaseURL() != second.URL {
		t.Errorf("seeds visited %d/%d, active=%q", failures.Load(), attempts.Load(), client.ActiveBaseURL())
	}
	if err := session.Write(fx.PayloadBytes); err != nil {
		t.Error(err)
	} else if data, err := session.Read(); err != nil || !bytes.Equal(data, fx.PayloadBytes) {
		t.Errorf("echo = %x, err=%v", data, err)
	} else if _, err := session.Read(); err == nil || errors.Is(err, io.EOF) {
		t.Errorf("expected error for text on binary tunnel, got %v", err)
	}
	if err := session.Close(); err != nil {
		t.Error(err)
	}
	<-done
}

func TestPortForwardRejectsInvalidPortAndPermanentErrors(t *testing.T) {
	var attempts atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		attempts.Add(1)
		if r.URL.RequestURI() != "/v1/capsules/cap%2F1/port-forward?port=65535" {
			t.Errorf("unexpected path: %s", r.URL)
		}
		w.WriteHeader(http.StatusForbidden)
	}))
	defer srv.Close()
	c := karyon.NewFailoverClient([]string{srv.URL, srv.URL}, "", "")
	for port, status := range map[uint16]int{0: http.StatusBadRequest, 65535: http.StatusForbidden} {
		_, err := c.OpenPortForward(context.Background(), "cap/1", port)
		var apiErr *karyon.APIError
		if !errors.As(err, &apiErr) || apiErr.StatusCode != status {
			t.Errorf("port %d: %v", port, err)
		}
	}
	if attempts.Load() != 1 {
		t.Errorf("expected one upgrade attempt, got %d", attempts.Load())
	}
}
