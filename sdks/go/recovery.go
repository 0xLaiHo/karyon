package karyon

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

var (
	ErrSnapshotChecksumMismatch      = errors.New("snapshot SHA-256 checksum mismatch")
	ErrInvalidSnapshotChecksumHeader = errors.New("snapshot response missing or invalid X-Karyon-Sha256 header")
)

type clusterCAError struct{ err error }

func (e clusterCAError) RoundTrip(*http.Request) (*http.Response, error) { return nil, e.err }

func (c *Client) withTransport(transport http.RoundTripper) {
	client := *c.HTTPClient
	client.Transport = transport
	c.HTTPClient = &client
}

// WithClusterCAPEM adds a PEM bundle or a single DER certificate to the client's trust roots.
func WithClusterCAPEM(caBytes []byte) Option {
	return func(c *Client) {
		transport, ok := c.HTTPClient.Transport.(*http.Transport)
		if !ok {
			transport, ok = http.DefaultTransport.(*http.Transport)
			if !ok {
				c.withTransport(clusterCAError{errors.New("cannot configure cluster CA on default transport")})
				return
			}
		}
		transport = transport.Clone()
		cfg := transport.TLSClientConfig
		if cfg == nil {
			cfg = &tls.Config{}
		}
		pool := cfg.RootCAs
		if pool == nil {
			pool, _ = x509.SystemCertPool()
			if pool == nil {
				pool = x509.NewCertPool()
			}
		} else {
			pool = pool.Clone()
		}
		if err := appendClusterCA(pool, caBytes); err != nil {
			c.withTransport(clusterCAError{fmt.Errorf("invalid cluster CA: %w", err)})
			return
		}
		cfg.RootCAs = pool
		cfg.InsecureSkipVerify = false
		transport.TLSClientConfig = cfg
		c.withTransport(transport)
	}
}

// Validate the entire bundle. AppendCertsFromPEM alone also reports success for a
// valid certificate followed by an unreadable certificate.
func appendClusterCA(pool *x509.CertPool, raw []byte) error {
	const begin = "-----BEGIN CERTIFICATE-----"
	if !bytes.Contains(raw, []byte(begin)) {
		cert, err := x509.ParseCertificate(raw)
		if err != nil {
			return err
		}
		pool.AddCert(cert)
		return nil
	}
	for rest := bytes.TrimSpace(raw); len(rest) > 0; {
		block, tail := pem.Decode(rest)
		if !bytes.HasPrefix(rest, []byte(begin)) || block == nil || block.Type != "CERTIFICATE" {
			return errors.New("malformed PEM certificate bundle")
		}
		encoded := rest[:len(rest)-len(tail)]
		if bytes.Count(encoded, []byte(begin)) != 1 || !pool.AppendCertsFromPEM(encoded) {
			return errors.New("malformed PEM certificate")
		}
		rest = bytes.TrimSpace(tail)
	}
	return nil
}

// WithClusterCAFile loads the cluster trust roots from a PEM or DER file.
func WithClusterCAFile(path string) Option {
	return func(c *Client) {
		raw, err := os.ReadFile(path)
		if err != nil {
			c.withTransport(clusterCAError{fmt.Errorf("read cluster CA: %w", err)})
			return
		}
		WithClusterCAPEM(raw)(c)
	}
}

type RecoveryState string

const (
	RecoveryAvailable              RecoveryState = "available"
	RecoveryInProgress             RecoveryState = "recovering"
	RecoveryTemporarilyUnreachable RecoveryState = "temporarilyUnreachable"
	RecoveryPermanentlyLost        RecoveryState = "permanentlyLost"
	RecoveryReleased               RecoveryState = "released"
	RecoveryFaulted                RecoveryState = "faulted"
)

type DiskLossReceipt struct {
	NodeID        string `json:"nodeId"`
	NodeEpoch     uint64 `json:"nodeEpoch"`
	ConfirmedAtMs int64  `json:"confirmedAtMs"`
	Reason        string `json:"reason"`
}

type NodeRecovery struct {
	NodeID          string           `json:"nodeId"`
	Epoch           uint64           `json:"epoch"`
	State           RecoveryState    `json:"state"`
	LeaseDeadlineMs int64            `json:"leaseDeadlineMs"`
	DiskLoss        *DiskLossReceipt `json:"diskLoss"`
}

type WorkspaceArtifactRef struct {
	SnapshotID   string `json:"snapshotId"`
	SHA256       string `json:"sha256"`
	Bytes        uint64 `json:"bytes"`
	DownloadPath string `json:"downloadPath"`
	RecordedAtMs int64  `json:"recordedAtMs"`
}

type CapsuleRecovery struct {
	CapsuleID      string                 `json:"capsuleId"`
	NodeID         string                 `json:"nodeId"`
	NodeEpoch      uint64                 `json:"nodeEpoch"`
	Lifecycle      string                 `json:"lifecycle"`
	WorkspaceState RecoveryState          `json:"workspaceState"`
	Artifacts      []WorkspaceArtifactRef `json:"artifacts"`
}

// GetNodeRecovery returns the administrator's current view of one execution Node.
func (c *Client) GetNodeRecovery(ctx context.Context, nodeID string) (*NodeRecovery, error) {
	var out NodeRecovery
	if err := c.doJSON(ctx, http.MethodGet, "/v1/nodes/"+url.PathEscape(nodeID)+"/recovery", nil, nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// ConfirmNodeDiskLoss permanently retires this Node ID. expectedEpoch is the
// epoch observed in GetNodeRecovery. A conflict requires operator reassessment.
func (c *Client) ConfirmNodeDiskLoss(ctx context.Context, nodeID string, expectedEpoch uint64, reason string) (*DiskLossReceipt, error) {
	var out DiskLossReceipt
	body := map[string]any{"expectedEpoch": expectedEpoch, "reason": reason}
	if err := c.doIdempotentJSON(ctx, http.MethodPost, "/v1/nodes/"+url.PathEscape(nodeID)+"/disk-loss", nil, body, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func (c *Client) GetCapsuleRecovery(ctx context.Context, capsuleID string) (*CapsuleRecovery, error) {
	var out CapsuleRecovery
	if err := c.doJSON(ctx, http.MethodGet, "/v1/capsules/"+url.PathEscape(capsuleID)+"/recovery", nil, nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// RetryLostJob returns the unique successor after disk loss or a lease-fenced
// execution. Leave replacementParentID empty to reuse submitted inputs or a
// surviving parent. Supply a Ready parent when the previous parent disk was lost.
func (c *Client) RetryLostJob(ctx context.Context, jobID, replacementParentID string) (*JobRunRecord, error) {
	body := map[string]string{}
	if replacementParentID != "" {
		body["parentCapsuleId"] = replacementParentID
	}
	var out JobRunRecord
	if err := c.doIdempotentJSON(ctx, http.MethodPost, "/v1/jobs/"+url.PathEscape(jobID)+"/retry", nil, body, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// SnapshotCapsule publishes the current workspace and associates it with the Capsule.
func (c *Client) SnapshotCapsule(ctx context.Context, capsuleID string) (*SnapshotUploadResponse, error) {
	var out SnapshotUploadResponse
	if err := c.doIdempotentJSON(ctx, http.MethodPost, "/v1/capsules/"+url.PathEscape(capsuleID)+"/snapshots", nil, nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// DownloadSnapshot writes the gzip representation and verifies the server's SHA-256
// header. On error, discard any bytes already written to dst.
func (c *Client) DownloadSnapshot(ctx context.Context, snapshotID string, dst io.Writer) error {
	_, _, err := c.downloadRecoveryArchive(ctx, "/v1/snapshots/"+url.PathEscape(snapshotID), dst)
	return err
}

// DownloadJobSnapshot writes the published winner archive with end-of-stream digest verification.
func (c *Client) DownloadJobSnapshot(ctx context.Context, jobID string, dst io.Writer) error {
	_, _, err := c.downloadRecoveryArchive(ctx, "/v1/jobs/"+url.PathEscape(jobID)+"/archive/snapshot", dst)
	return err
}

func (c *Client) downloadRecoveryArchive(ctx context.Context, path string, dst io.Writer) (string, int64, error) {
	resp, err := c.doRawWithFailover(ctx, http.MethodGet, path, nil, nil, true)
	if err != nil {
		return "", 0, err
	}
	defer resp.Body.Close()
	if err := checkResponse(resp); err != nil {
		return "", 0, err
	}
	want := resp.Header.Get("X-Karyon-Sha256")
	if digest, err := hex.DecodeString(want); err != nil || len(digest) != sha256.Size {
		return "", 0, fmt.Errorf("snapshot %q header %q: %w", path, want, ErrInvalidSnapshotChecksumHeader)
	}
	hash := sha256.New()
	n, err := io.CopyBuffer(io.MultiWriter(dst, hash), resp.Body, make([]byte, 64*1024))
	if err != nil {
		return "", n, err
	}
	got := hex.EncodeToString(hash.Sum(nil))
	if !strings.EqualFold(got, want) {
		return "", n, fmt.Errorf("snapshot %q expected %s, got %s: %w", path, want, got, ErrSnapshotChecksumMismatch)
	}
	return got, n, nil
}

func (c *Client) downloadArchiveFile(ctx context.Context, path, dstPath string) (string, int64, error) {
	file, err := os.CreateTemp(filepath.Dir(dstPath), ".karyon-snapshot-*")
	if err != nil {
		return "", 0, err
	}
	defer os.Remove(file.Name())
	digest, n, downloadErr := c.downloadRecoveryArchive(ctx, path, file)
	closeErr := file.Close()
	if downloadErr != nil {
		return "", n, downloadErr
	}
	if closeErr != nil {
		return "", n, closeErr
	}
	if err := os.Rename(file.Name(), dstPath); err != nil {
		return "", n, err
	}
	return digest, n, nil
}

func (c *Client) DownloadSnapshotToFile(ctx context.Context, snapshotID, dstPath string) (string, int64, error) {
	return c.downloadArchiveFile(ctx, "/v1/snapshots/"+url.PathEscape(snapshotID), dstPath)
}

func (c *Client) DownloadJobSnapshotToFile(ctx context.Context, jobID, dstPath string) (string, int64, error) {
	return c.downloadArchiveFile(ctx, "/v1/jobs/"+url.PathEscape(jobID)+"/archive/snapshot", dstPath)
}

func (c *Client) GetOpenAPI(ctx context.Context) (map[string]any, error) {
	var out map[string]any
	err := c.doJSON(ctx, http.MethodGet, "/v1/openapi.json", nil, nil, &out)
	return out, err
}

// These POST operations have server-side replay semantics without an idempotency key.
func (c *Client) doIdempotentJSON(ctx context.Context, method, path string, headers map[string]string, in, out any) error {
	var payload []byte
	reqHeaders := make(map[string]string, len(headers)+1)
	for key, value := range headers {
		reqHeaders[key] = value
	}
	if in != nil {
		var err error
		payload, err = json.Marshal(in)
		if err != nil {
			return err
		}
		reqHeaders["Content-Type"] = "application/json"
	}
	resp, err := c.doRawWithFailover(ctx, method, path, reqHeaders, payload, true)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if err := checkResponse(resp); err != nil {
		return err
	}
	if out == nil || resp.StatusCode == http.StatusNoContent {
		return nil
	}
	return json.NewDecoder(resp.Body).Decode(out)
}

// OpenPtyWithClusterCA uses the same TLS trust roots as the REST client.
func (c *Client) OpenPtyWithClusterCA(ctx context.Context, capsuleID string, command []string, cols, rows uint16) (*PtySession, error) {
	if invalid, ok := c.HTTPClient.Transport.(clusterCAError); ok {
		return nil, invalid.err
	}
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
	seeds := c.seeds()
	c.seedMu.RLock()
	start := c.activeSeed % len(seeds)
	c.seedMu.RUnlock()
	var lastErr error
	for i := range seeds {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		idx := (start + i) % len(seeds)
		session, err := c.upgradeClusterPty(ctx, seeds[idx], path)
		if err == nil {
			c.setActiveSeed(idx)
			return session, nil
		}
		lastErr = err
	}
	return nil, fmt.Errorf("open PTY across %d server seeds failed: %w", len(seeds), lastErr)
}

func (c *Client) upgradeClusterPty(ctx context.Context, base, path string) (*PtySession, error) {
	if c.HTTPClient.Timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, c.HTTPClient.Timeout)
		defer cancel()
	}
	req, err := c.newRequestOnBase(ctx, base, http.MethodGet, path, nil)
	if err != nil {
		return nil, err
	}
	u := req.URL
	var dialer net.Dialer
	var conn net.Conn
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
	default:
		return nil, fmt.Errorf("unsupported PTY URL scheme %q", u.Scheme)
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
		return nil, &APIError{StatusCode: resp.StatusCode, Message: "websocket upgrade rejected"}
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
		return nil, errors.New("invalid websocket upgrade response")
	}
	if !stop() {
		return nil, ctx.Err()
	}
	upgraded = true
	return &PtySession{conn: conn, br: br}, nil
}
