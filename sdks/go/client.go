package karyon

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

// DefaultSnapshotMaxBytes caps UploadSnapshotDir at 512 MiB by default.
const DefaultSnapshotMaxBytes int64 = 512 * 1024 * 1024

// ErrSnapshotTooLarge is returned when the compressed snapshot exceeds maxBytes.
var ErrSnapshotTooLarge = errors.New("snapshot upload exceeds configured byte limit")

// Client is the official zero-dependency Go SDK client for the Karyon Control Plane API,
// supporting multi-Server seed failover, health probing, and Last-Event-ID SSE auto-reconnect.
type Client struct {
	BaseURL     string
	BaseURLs    []string
	APIKey      string
	Namespace   string
	Traceparent string
	HTTPClient  *http.Client

	failoverRetryBudget time.Duration
	seedMu              sync.RWMutex
	activeSeed          int
}

type Option func(*Client)

func WithTimeout(d time.Duration) Option {
	return func(c *Client) {
		c.HTTPClient.Timeout = d
	}
}

// WithFailoverRetryBudget limits how long a replayable call may start new
// attempts, including time spent on the first seed. The default is 5 seconds.
// A non-positive duration disables retries.
func WithFailoverRetryBudget(d time.Duration) Option {
	return func(c *Client) {
		c.failoverRetryBudget = d
	}
}

func WithHTTPClient(hc *http.Client) Option {
	return func(c *Client) {
		if hc != nil {
			c.HTTPClient = hc
		}
	}
}

func WithSeedURLs(urls []string) Option {
	return func(c *Client) {
		var cleaned []string
		for _, u := range urls {
			trimmed := strings.TrimRight(strings.TrimSpace(u), "/")
			if trimmed != "" {
				cleaned = append(cleaned, trimmed)
			}
		}
		if len(cleaned) > 0 {
			c.BaseURLs = cleaned
			c.BaseURL = cleaned[0]
		}
	}
}

func WithTraceparent(tp string) Option {
	return func(c *Client) {
		c.Traceparent = strings.TrimSpace(tp)
	}
}

func NewClient(baseURL, apiKey, namespace string, opts ...Option) *Client {
	clean := strings.TrimRight(strings.TrimSpace(baseURL), "/")
	c := &Client{
		failoverRetryBudget: 5 * time.Second,
		BaseURL:             clean,
		BaseURLs:            []string{clean},
		APIKey:              apiKey,
		Namespace:           namespace,
		HTTPClient: &http.Client{
			Timeout: 60 * time.Second,
		},
	}
	for _, opt := range opts {
		opt(c)
	}
	return c
}

// NewFailoverClient constructs an HA client targeting a multi-Server seed list.
func NewFailoverClient(baseURLs []string, apiKey, namespace string, opts ...Option) *Client {
	first := ""
	if len(baseURLs) > 0 {
		first = baseURLs[0]
	}
	allOpts := append([]Option{WithSeedURLs(baseURLs)}, opts...)
	return NewClient(first, apiKey, namespace, allOpts...)
}

func (c *Client) seeds() []string {
	if len(c.BaseURLs) > 0 {
		return c.BaseURLs
	}
	return []string{strings.TrimRight(c.BaseURL, "/")}
}

// ActiveBaseURL returns the currently active healthy Karyon Control server seed URL.
func (c *Client) ActiveBaseURL() string {
	s := c.seeds()
	c.seedMu.RLock()
	idx := c.activeSeed % len(s)
	c.seedMu.RUnlock()
	return s[idx]
}

func (c *Client) setActiveSeed(idx int) {
	s := c.seeds()
	c.seedMu.Lock()
	c.activeSeed = idx % len(s)
	c.BaseURL = s[c.activeSeed]
	c.seedMu.Unlock()
}

func isRetryableStatus(code int) bool {
	return code == http.StatusBadGateway || code == http.StatusServiceUnavailable || code == http.StatusGatewayTimeout
}

func isIdempotentCall(method string, headers map[string]string) bool {
	switch method {
	case http.MethodGet, http.MethodHead, http.MethodOptions, http.MethodPut:
		return true
	}
	if headers != nil {
		for k, v := range headers {
			if strings.EqualFold(k, "Idempotency-Key") && strings.TrimSpace(v) != "" {
				return true
			}
		}
	}
	return false
}

// ProbeHealthySeed checks /v1/health across configured seeds and promotes the first healthy replica.
func (c *Client) ProbeHealthySeed(ctx context.Context) (string, error) {
	var seed string
	resp, err := c.sendWithFailover(ctx, true, func(base string) (*http.Request, error) {
		seed = base
		return http.NewRequestWithContext(ctx, http.MethodGet, base+"/v1/health", nil)
	})
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if err := checkResponse(resp); err != nil {
		return "", err
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	return seed, nil
}

func (c *Client) newRequestOnBase(ctx context.Context, base, method, path string, body io.Reader) (*http.Request, error) {
	req, err := http.NewRequestWithContext(ctx, method, base+path, body)
	if err != nil {
		return nil, err
	}
	if c.Namespace != "" {
		req.Header.Set("X-Karyon-Namespace", c.Namespace)
	}
	if c.APIKey != "" {
		req.Header.Set("Authorization", "Bearer "+c.APIKey)
	}
	if c.Traceparent != "" {
		req.Header.Set("traceparent", c.Traceparent)
	}
	return req, nil
}

func (c *Client) newRequest(ctx context.Context, method, path string, body io.Reader) (*http.Request, error) {
	return c.newRequestOnBase(ctx, c.ActiveBaseURL(), method, path, body)
}

func (c *Client) doRawWithFailover(ctx context.Context, method, path string, headers map[string]string, payload []byte, retryable bool) (*http.Response, error) {
	return c.sendWithFailover(ctx, retryable, func(base string) (*http.Request, error) {
		var body io.Reader
		if payload != nil {
			body = bytes.NewReader(payload)
		}
		req, err := c.newRequestOnBase(ctx, base, method, path, body)
		if err != nil {
			return nil, err
		}
		for k, v := range headers {
			// net/http considers even an empty key replayable on a reused connection.
			if strings.EqualFold(k, "Idempotency-Key") && strings.TrimSpace(v) == "" {
				continue
			}
			req.Header.Set(k, v)
		}
		return req, nil
	})
}

type cancelOnClose struct {
	io.ReadCloser
	cancel context.CancelFunc
}

func (b cancelOnClose) Close() error {
	defer b.cancel()
	return b.ReadCloser.Close()
}

// The first request keeps its normal timeout. On retries, bound the wait for
// headers, then let successful SSE and download bodies outlive the election.
func (c *Client) sendReplayable(req *http.Request, deadline time.Time, retry bool) (*http.Response, error) {
	ctx, cancel := context.WithCancel(req.Context())
	if retry {
		timer := time.AfterFunc(time.Until(deadline), cancel)
		defer timer.Stop()
	}
	resp, err := c.HTTPClient.Do(req.WithContext(ctx))
	if err != nil {
		cancel()
		return resp, err
	}
	if !isRetryableStatus(resp.StatusCode) {
		resp.Body = cancelOnClose{resp.Body, cancel}
		return resp, nil
	}
	// A transient response can stall after its headers, even on the first
	// seed. Release the connection and preserve the error body for callers.
	if !retry {
		timer := time.AfterFunc(time.Until(deadline), cancel)
		defer timer.Stop()
	}
	raw := readErrorBody(resp)
	_ = resp.Body.Close()
	cancel()
	resp.Body = io.NopCloser(bytes.NewReader(raw))
	return resp, nil
}

func (c *Client) sendWithFailover(ctx context.Context, retryable bool, build func(string) (*http.Request, error)) (*http.Response, error) {
	if retryable {
		return c.withSeedRetries(ctx, build, c.sendReplayable)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	req, err := build(c.ActiveBaseURL())
	if err != nil {
		return nil, err
	}
	// A default http.Client follows 307/308 by sending the POST again.
	// Keep caller-supplied redirect policies, but never replay by default.
	if req.Method == http.MethodPost && c.HTTPClient.CheckRedirect == nil {
		once := *c.HTTPClient
		once.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
		return once.Do(req)
	}
	return c.HTTPClient.Do(req)
}

// withSeedRetries shares one election window across all seeds for a replayable
// request or WebSocket handshake. Build errors are permanent. A sender must
// release transient responses before retry and only return 101 after validation.
func (c *Client) withSeedRetries(ctx context.Context, build func(string) (*http.Request, error), send func(*http.Request, time.Time, bool) (*http.Response, error)) (*http.Response, error) {
	if invalid, ok := c.HTTPClient.Transport.(clusterCAError); ok {
		return nil, invalid.err
	}
	seeds := c.seeds()
	c.seedMu.RLock()
	start := c.activeSeed % len(seeds)
	c.seedMu.RUnlock()

	budget := c.failoverRetryBudget
	if timeout := c.HTTPClient.Timeout; timeout > 0 {
		budget = min(budget, timeout)
	}
	deadline := time.Now().Add(budget)
	backoff := 50 * time.Millisecond
	var retryAfter time.Duration
	var lastResp *http.Response
	var lastErr error
	for off := 0; ; off++ {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if off > 0 && time.Until(deadline) <= 0 {
			return lastResp, lastErr
		}
		idx := (start + off) % len(seeds)
		req, err := build(seeds[idx])
		if err != nil {
			return nil, err
		}
		resp, err := send(req, deadline, off > 0)
		if err != nil {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			if off > 0 && time.Until(deadline) <= 0 {
				return lastResp, lastErr
			}
			// A rejected redirect or invalid upgrade is a permanent failure.
			if resp != nil || errors.Is(err, context.Canceled) {
				return nil, err
			}
		} else if !isRetryableStatus(resp.StatusCode) {
			if resp.StatusCode == http.StatusSwitchingProtocols || (resp.StatusCode >= 200 && resp.StatusCode < 300) {
				c.setActiveSeed(idx)
			}
			return resp, nil
		} else {
			if seconds, err := strconv.ParseFloat(strings.TrimSpace(resp.Header.Get("Retry-After")), 64); err == nil && seconds > 0 {
				retryAfter = max(retryAfter, time.Duration(min(seconds, 0.5)*float64(time.Second)))
			}
		}
		lastResp, lastErr = resp, err

		// Delay only after every seed has failed, even with Retry-After.
		remaining := time.Until(deadline)
		if (off+1)%len(seeds) != 0 || remaining <= 0 {
			continue
		}
		delay := time.Duration(float64(backoff) * (0.75 + rand.Float64()/2))
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(min(max(delay, retryAfter), remaining)):
		}
		retryAfter = 0
		backoff = min(2*backoff, 800*time.Millisecond)
	}
}

func (c *Client) doJSON(ctx context.Context, method, path string, headers map[string]string, in any, out any) error {
	var payload []byte
	reqHeaders := map[string]string{}
	for k, v := range headers {
		reqHeaders[k] = v
	}
	if in != nil {
		raw, err := json.Marshal(in)
		if err != nil {
			return err
		}
		payload = raw
		reqHeaders["Content-Type"] = "application/json"
	}
	resp, err := c.doRawWithFailover(ctx, method, path, reqHeaders, payload, isIdempotentCall(method, reqHeaders))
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

func readErrorBody(resp *http.Response) []byte {
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	return raw
}

func checkResponse(resp *http.Response) error {
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		return nil
	}
	raw := readErrorBody(resp)
	msg := strings.TrimSpace(string(raw))
	var parsed struct {
		Error string `json:"error"`
	}
	if json.Unmarshal(raw, &parsed) == nil && parsed.Error != "" {
		msg = parsed.Error
	}
	return &APIError{
		StatusCode: resp.StatusCode,
		Message:    msg,
	}
}

// UploadSnapshotDir packs dir into a gzipped tar archive, filtering .gitignore build
// artifacts while strictly preserving .git/, enforces maxBytes (default 512 MiB), and
// uploads it to POST /v1/snapshots/upload.
func (c *Client) UploadSnapshotDir(ctx context.Context, dir string, maxBytes int64) (*SnapshotUploadResponse, error) {
	if maxBytes <= 0 {
		maxBytes = DefaultSnapshotMaxBytes
	}
	archiveBytes, err := packDirPreservingGit(dir, maxBytes)
	if err != nil {
		return nil, err
	}
	req, err := c.newRequest(ctx, http.MethodPost, "/v1/snapshots/upload", bytes.NewReader(archiveBytes))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/gzip")
	resp, err := c.HTTPClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if err := checkResponse(resp); err != nil {
		return nil, err
	}
	var out SnapshotUploadResponse
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return nil, err
	}
	return &out, nil
}

type gitIgnoreRule struct {
	baseDir  string
	pattern  string
	negated  bool
	dirOnly  bool
	anchored bool
}

func parseGitIgnoreRules(baseDir, content string) []gitIgnoreRule {
	var rules []gitIgnoreRule
	for _, rawLine := range strings.Split(content, "\n") {
		line := strings.TrimSuffix(rawLine, "\r")
		for strings.HasSuffix(line, " ") && !strings.HasSuffix(line, `\ `) {
			line = line[:len(line)-1]
		}
		line = strings.ReplaceAll(line, `\ `, " ")
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		negated := false
		rest := line
		if strings.HasPrefix(line, "!") {
			negated = true
			rest = line[1:]
		} else if strings.HasPrefix(line, `\#`) || strings.HasPrefix(line, `\!`) {
			rest = line[1:]
		}
		dirOnly := strings.HasSuffix(rest, "/")
		rest = strings.TrimRight(rest, "/")
		hasLeadingSlash := strings.HasPrefix(rest, "/")
		pat := strings.TrimLeft(rest, "/")
		if pat == "" || pat == ".git" {
			continue
		}
		anchored := hasLeadingSlash || strings.Contains(pat, "/")
		rules = append(rules, gitIgnoreRule{
			baseDir:  baseDir,
			pattern:  pat,
			negated:  negated,
			dirOnly:  dirOnly,
			anchored: anchored,
		})
	}
	return rules
}

func globMatchSegment(pat, text string) bool {
	p := []rune(pat)
	t := []rune(text)
	m, n := len(p), len(t)
	dp := make([][]bool, m+1)
	for i := range dp {
		dp[i] = make([]bool, n+1)
	}
	dp[m][n] = true
	for i := m - 1; i >= 0; i-- {
		if p[i] == '*' {
			dp[i][n] = dp[i+1][n]
		}
	}
	for i := m - 1; i >= 0; i-- {
		for j := n - 1; j >= 0; j-- {
			switch p[i] {
			case '*':
				dp[i][j] = dp[i+1][j] || dp[i][j+1]
			case '?':
				dp[i][j] = dp[i+1][j+1]
			case '[':
				closeIdx := -1
				for k := i + 1; k < m; k++ {
					if p[k] == ']' {
						closeIdx = k
						break
					}
				}
				if closeIdx > i+1 {
					class := p[i+1 : closeIdx]
					neg := false
					if len(class) > 0 && (class[0] == '!' || class[0] == '^') {
						neg = true
						class = class[1:]
					}
					matched := false
					for k := 0; k < len(class); {
						if k+2 < len(class) && class[k+1] == '-' {
							if t[j] >= class[k] && t[j] <= class[k+2] {
								matched = true
							}
							k += 3
						} else {
							if t[j] == class[k] {
								matched = true
							}
							k++
						}
					}
					if neg {
						matched = !matched
					}
					dp[i][j] = matched && dp[closeIdx+1][j+1]
				} else {
					dp[i][j] = p[i] == t[j] && dp[i+1][j+1]
				}
			default:
				dp[i][j] = p[i] == t[j] && dp[i+1][j+1]
			}
		}
	}
	return dp[0][0]
}

func globMatchPath(pat, rel string) bool {
	pSegs := strings.Split(pat, "/")
	tSegs := strings.Split(rel, "/")
	m, n := len(pSegs), len(tSegs)
	dp := make([][]bool, m+1)
	for i := range dp {
		dp[i] = make([]bool, n+1)
	}
	dp[m][n] = true
	for i := m - 1; i >= 0; i-- {
		if pSegs[i] == "**" {
			dp[i][n] = dp[i+1][n]
		}
	}
	for i := m - 1; i >= 0; i-- {
		for j := n - 1; j >= 0; j-- {
			if pSegs[i] == "**" {
				dp[i][j] = dp[i+1][j] || dp[i][j+1]
			} else {
				dp[i][j] = globMatchSegment(pSegs[i], tSegs[j]) && dp[i+1][j+1]
			}
		}
	}
	return dp[0][0]
}

func gitIgnoreRuleMatches(rule gitIgnoreRule, relPosix string, isDir bool) bool {
	if rule.dirOnly && !isDir {
		return false
	}
	subRel := relPosix
	if rule.baseDir != "" {
		prefix := rule.baseDir + "/"
		if !strings.HasPrefix(relPosix, prefix) {
			return false
		}
		subRel = relPosix[len(prefix):]
	}
	if rule.anchored {
		return globMatchPath(rule.pattern, subRel)
	}
	if rule.pattern == "**" {
		return true
	}
	base := subRel
	if idx := strings.LastIndex(subRel, "/"); idx >= 0 {
		base = subRel[idx+1:]
	}
	return globMatchSegment(rule.pattern, base)
}

func isIgnoredByRules(rules []gitIgnoreRule, relPosix string, isDir bool) bool {
	if relPosix == ".git" || strings.HasPrefix(relPosix, ".git/") {
		return false
	}
	ignored := false
	for _, r := range rules {
		if gitIgnoreRuleMatches(r, relPosix, isDir) {
			ignored = !r.negated
		}
	}
	return ignored
}

func packDirPreservingGit(root string, maxBytes int64) ([]byte, error) {
	baseRules := parseGitIgnoreRules("", "target/\nnode_modules/\n__pycache__/\n.venv/\ndist/\n")

	var buf bytes.Buffer
	gz, err := gzip.NewWriterLevel(&buf, gzip.BestSpeed)
	if err != nil {
		return nil, err
	}
	tw := tar.NewWriter(gz)

	var walkDir func(dir, relDirPosix string, inherited []gitIgnoreRule) error
	walkDir = func(dir, relDirPosix string, inherited []gitIgnoreRule) error {
		rules := make([]gitIgnoreRule, len(inherited))
		copy(rules, inherited)
		if relDirPosix != ".git" && !strings.HasPrefix(relDirPosix, ".git/") {
			giPath := filepath.Join(dir, ".gitignore")
			if fi, statErr := os.Lstat(giPath); statErr == nil && fi.Mode().IsRegular() {
				if raw, readErr := os.ReadFile(giPath); readErr == nil {
					rules = append(rules, parseGitIgnoreRules(relDirPosix, string(raw))...)
				}
			}
		}

		entries, err := os.ReadDir(dir)
		if err != nil {
			return err
		}
		for _, entry := range entries {
			name := entry.Name()
			fullPath := filepath.Join(dir, name)
			info, err := os.Lstat(fullPath)
			if err != nil {
				return err
			}
			// Never follow symlinks when packing workspace snapshots (K21).
			if info.Mode()&os.ModeSymlink != 0 {
				continue
			}
			relPosix := name
			if relDirPosix != "" {
				relPosix = relDirPosix + "/" + name
			}
			isDir := info.IsDir()
			if isIgnoredByRules(rules, relPosix, isDir) {
				continue
			}
			if isDir {
				if err := walkDir(fullPath, relPosix, rules); err != nil {
					return err
				}
				continue
			}
			if !info.Mode().IsRegular() {
				continue
			}
			hdr, err := tar.FileInfoHeader(info, "")
			if err != nil {
				return err
			}
			hdr.Name = relPosix
			if err := tw.WriteHeader(hdr); err != nil {
				return err
			}
			f, err := os.Open(fullPath)
			if err != nil {
				return err
			}
			_, copyErr := io.Copy(tw, f)
			_ = f.Close()
			if copyErr != nil {
				return copyErr
			}
		}
		return nil
	}

	if err := walkDir(root, "", baseRules); err != nil {
		_ = tw.Close()
		_ = gz.Close()
		return nil, err
	}
	if err := tw.Close(); err != nil {
		_ = gz.Close()
		return nil, err
	}
	if err := gz.Close(); err != nil {
		return nil, err
	}
	if int64(buf.Len()) > maxBytes {
		return nil, fmt.Errorf("%w: got %d bytes, limit %d", ErrSnapshotTooLarge, buf.Len(), maxBytes)
	}
	return buf.Bytes(), nil
}

// SubmitJobWithKey submits an AgentJob with (Namespace, Idempotency-Key) deduplication.
func (c *Client) SubmitJobWithKey(ctx context.Context, reqBody SubmitJobRequest, idempotencyKey string) (*JobRunRecord, error) {
	var out JobRunRecord
	headers := map[string]string{"Idempotency-Key": idempotencyKey}
	if err := c.doJSON(ctx, http.MethodPost, "/v1/jobs", headers, reqBody, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func (c *Client) GetJob(ctx context.Context, jobID string) (*JobRunRecord, error) {
	var out JobRunRecord
	if err := c.doJSON(ctx, http.MethodGet, "/v1/jobs/"+url.PathEscape(jobID), nil, nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func (c *Client) GetJobArchive(ctx context.Context, jobID string) (*JobArchiveResponse, error) {
	var out JobArchiveResponse
	if err := c.doJSON(ctx, http.MethodGet, "/v1/jobs/"+url.PathEscape(jobID)+"/archive", nil, nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func (c *Client) ListApprovals(ctx context.Context, jobID string) ([]ParkedJobApproval, error) {
	path := "/v1/approvals"
	if jobID != "" {
		path += "?jobId=" + url.QueryEscape(jobID)
	}
	var out []ParkedJobApproval
	if err := c.doJSON(ctx, http.MethodGet, path, nil, nil, &out); err != nil {
		return nil, err
	}
	return out, nil
}

func (c *Client) ApproveScoped(ctx context.Context, approvalID string, scopeOverride map[string]any) (*CapabilityGrant, error) {
	body := map[string]any{"scopeOverride": scopeOverride}
	var resp struct {
		Grant CapabilityGrant `json:"grant"`
	}
	if err := c.doJSON(ctx, http.MethodPost, "/v1/approvals/"+url.PathEscape(approvalID)+"/approve", nil, body, &resp); err != nil {
		return nil, err
	}
	return &resp.Grant, nil
}

// DenyApproval denies a parked request and returns its resulting state.
func (c *Client) DenyApproval(ctx context.Context, approvalID string) (*ApprovalRequest, error) {
	var out ApprovalRequest
	if err := c.doJSON(ctx, http.MethodPost, "/v1/approvals/"+url.PathEscape(approvalID)+"/deny", nil, nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// ErrBudgetPoolOutcomeUnknown means creation could not be confirmed by pool ID.
var ErrBudgetPoolOutcomeUnknown = errors.New("budget pool creation outcome unknown")

// CreateBudgetPool posts once. If the acknowledgement is lost, only a read
// matching the original pool identity and creation parameters confirms success.
func (c *Client) CreateBudgetPool(ctx context.Context, spec BudgetPoolSpec) (*BudgetPoolState, error) {
	pool := new(BudgetPoolState)
	if err := c.doJSON(ctx, http.MethodPost, "/v1/budget-pools", nil, spec, pool); err != nil {
		var apiErr *APIError
		if ctx.Err() != nil || (errors.As(err, &apiErr) && apiErr.StatusCode < 500) {
			return nil, err
		}
		var readErr error
		pool, readErr = c.GetBudgetPool(ctx, spec.PoolID)
		if readErr != nil {
			return nil, fmt.Errorf("%w for %q after %w (lookup: %v)", ErrBudgetPoolOutcomeUnknown, spec.PoolID, err, readErr)
		}
	}
	namespace := c.Namespace
	if namespace == "" {
		namespace = spec.Namespace
	}
	if pool.PoolID != spec.PoolID || pool.Namespace != namespace {
		return nil, fmt.Errorf("%w for %q", ErrBudgetPoolOutcomeUnknown, spec.PoolID)
	}
	if pool.MaxCostMicroUsd != spec.MaxCostMicroUsd || pool.PricingVersion != spec.PricingVersion {
		return nil, &APIError{StatusCode: http.StatusConflict, Message: "poolId already bound to different creation parameters"}
	}
	return pool, nil
}

func (c *Client) GetBudgetPool(ctx context.Context, poolID string) (*BudgetPoolState, error) {
	if strings.TrimSpace(poolID) == "" || poolID == "." || poolID == ".." {
		return nil, &APIError{StatusCode: http.StatusBadRequest, Message: "invalid poolId"}
	}
	var out BudgetPoolState
	if err := c.doJSON(ctx, http.MethodGet, "/v1/budget-pools/"+url.PathEscape(poolID), nil, nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// ListAuditEvents returns a page of audit events and the server's chain status.
// Nil parameters leave pagination defaults to the server.
func (c *Client) ListAuditEvents(ctx context.Context, afterSeq *uint64, limit *int) (*AuditListResponse, error) {
	query := url.Values{}
	if afterSeq != nil {
		query.Set("after_seq", formatAfterSeq(*afterSeq))
	}
	if limit != nil {
		query.Set("limit", strconv.Itoa(*limit))
	}
	path := "/v1/audit"
	if len(query) != 0 {
		path += "?" + query.Encode()
	}
	var out AuditListResponse
	if err := c.doJSON(ctx, http.MethodGet, path, nil, nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// CreateService registers a Raft-durable AgentService via POST /v1/services.
func (c *Client) CreateService(ctx context.Context, body map[string]any) (map[string]any, error) {
	var out map[string]any
	if err := c.doJSON(ctx, http.MethodPost, "/v1/services", nil, body, &out); err != nil {
		return nil, err
	}
	return out, nil
}

// ListServices lists AgentServices in the caller namespace.
func (c *Client) ListServices(ctx context.Context) ([]map[string]any, error) {
	var out []map[string]any
	if err := c.doJSON(ctx, http.MethodGet, "/v1/services", nil, nil, &out); err != nil {
		return nil, err
	}
	return out, nil
}

// GetService retrieves one AgentService by workload ID.
func (c *Client) GetService(ctx context.Context, serviceID string) (map[string]any, error) {
	var out map[string]any
	if err := c.doJSON(ctx, http.MethodGet, "/v1/services/"+url.PathEscape(serviceID), nil, nil, &out); err != nil {
		return nil, err
	}
	return out, nil
}

// DeleteService deletes an AgentService.
func (c *Client) DeleteService(ctx context.Context, serviceID string) error {
	return c.doJSON(ctx, http.MethodDelete, "/v1/services/"+url.PathEscape(serviceID), nil, nil, nil)
}

// IngestServiceWebhook sends an HMAC-SHA256 signed alert event with automatic seed failover.
func (c *Client) IngestServiceWebhook(ctx context.Context, serviceID, webhookSecret, eventID string, payload any) (map[string]any, error) {
	raw, err := json.Marshal(map[string]any{
		"eventId": eventID,
		"payload": payload,
	})
	if err != nil {
		return nil, err
	}
	mac := hmac.New(sha256.New, []byte(webhookSecret))
	mac.Write(raw)
	sig := "sha256=" + hex.EncodeToString(mac.Sum(nil))
	resp, err := c.doRawWithFailover(
		ctx,
		http.MethodPost,
		"/v1/services/"+url.PathEscape(serviceID)+"/events",
		map[string]string{
			"Content-Type":       "application/json",
			"X-Karyon-Signature": sig,
		},
		raw,
		true,
	)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if err := checkResponse(resp); err != nil {
		return nil, err
	}
	var out map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return nil, err
	}
	return out, nil
}

func formatAfterSeq(afterSeq uint64) string {
	return strconv.FormatUint(afterSeq, 10)
}
