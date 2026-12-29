package karyon_test

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	karyon "github.com/karyon-sh/karyon-go"
	"github.com/karyon-sh/karyon-go/guest"
)

type recoveryFixtures struct {
	NodeID                 string
	EscapedNodeID          string
	NodeRecovery           json.RawMessage
	DiskLossDeclaration    json.RawMessage
	DiskLossReceipt        json.RawMessage
	CapsuleID              string
	CapsuleRecovery        json.RawMessage
	SnapshotUploadResponse json.RawMessage
	SampleSnapshotUTF8     string
	SnapshotChecksumHeader string
	RetryJobID             string
	ReplacementParentID    string
	RetryJobResponse       json.RawMessage
}

type contractFixtures struct {
	ScenarioParity           scenarioParityFixture `json:"scenarioParity"`
	RecoveryAndSnapshots     recoveryFixtures      `json:"recoveryAndSnapshots"`
	OpenAPIRequiredEndpoints map[string][]string   `json:"openapiRequiredEndpoints"`
	OpenAPIRequiredSchemas   []string              `json:"openapiRequiredSchemas"`
	Version                  string                `json:"version"`
	NamespaceReplay          struct {
		Namespace      string                   `json:"namespace"`
		IdempotencyKey string                   `json:"idempotencyKey"`
		ParentID       string                   `json:"parentId"`
		RequestBody    karyon.ForkRequestParams `json:"requestBody"`
		ResponseBody   karyon.ForkOutcome       `json:"responseBody"`
		ConflictStatus int                      `json:"conflictStatus"`
		ConflictBody   map[string]string        `json:"conflictBody"`
	} `json:"namespaceReplay"`
	QueuedSameParentFork struct {
		ParentID         string   `json:"parentId"`
		Keys             []string `json:"keys"`
		ExpectedChildIDs []string `json:"expectedChildIds"`
	} `json:"queuedSameParentFork"`
	CapsuleBusy struct {
		Status int               `json:"status"`
		Body   map[string]string `json:"body"`
	} `json:"capsuleBusy"`
	WritableExternalMountRejection struct {
		Status int                `json:"status"`
		Spec   karyon.CapsuleSpec `json:"spec"`
		Body   map[string]string  `json:"body"`
	} `json:"writableExternalMountRejection"`
	SseCursorAndEvictionGap struct {
		AfterSeq                 uint64 `json:"afterSeq"`
		RawStream                string `json:"rawStream"`
		ExpectedDroppedBeforeSeq uint64 `json:"expectedDroppedBeforeSeq"`
		ExpectedLastSeq          uint64 `json:"expectedLastSeq"`
	} `json:"sseCursorAndEvictionGap"`
	ProtectedTestPathsJob struct {
		IdempotencyKey string                  `json:"idempotencyKey"`
		RequestBody    karyon.SubmitJobRequest `json:"requestBody"`
	} `json:"protectedTestPathsJob"`
	GitignoreSnapshotPacking struct {
		RootGitignore    string            `json:"rootGitignore"`
		NestedGitignores map[string]string `json:"nestedGitignores"`
		Files            []string          `json:"files"`
		ExpectedIncluded []string          `json:"expectedIncluded"`
		ExpectedExcluded []string          `json:"expectedExcluded"`
	} `json:"gitignoreSnapshotPacking"`
}

func loadFixtures(t *testing.T) contractFixtures {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "fixtures", "contract_fixtures.json"))
	if err != nil {
		t.Fatalf("read contract_fixtures.json: %v", err)
	}
	var fx contractFixtures
	if err := json.Unmarshal(raw, &fx); err != nil {
		t.Fatalf("unmarshal fixtures: %v", err)
	}
	return fx
}

func TestSharedContractFixturesAndSseIterator(t *testing.T) {
	fx := loadFixtures(t)
	var mu sync.Mutex
	seenForks := map[string]string{}
	seenJobs := map[string]karyon.JobRunRecord{}
	queueCount := 0
	var capturedLastEventID string

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ns := r.Header.Get("X-Karyon-Namespace")
		idem := r.Header.Get("Idempotency-Key")
		switch {
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/fork"):
			body, _ := io.ReadAll(r.Body)
			if idem == fx.NamespaceReplay.IdempotencyKey {
				mu.Lock()
				prev, exists := seenForks[ns+":"+idem]
				if !exists {
					seenForks[ns+":"+idem] = string(body)
				}
				mu.Unlock()
				if exists && prev != string(body) {
					w.WriteHeader(fx.NamespaceReplay.ConflictStatus)
					_ = json.NewEncoder(w).Encode(fx.NamespaceReplay.ConflictBody)
					return
				}
				_ = json.NewEncoder(w).Encode(fx.NamespaceReplay.ResponseBody)
				return
			}
			// Queued same-parent Fork
			mu.Lock()
			idx := queueCount
			queueCount++
			mu.Unlock()
			out := fx.NamespaceReplay.ResponseBody
			out.ForkKey.RequestID = idem
			out.ChildID = fx.QueuedSameParentFork.ExpectedChildIDs[idx]
			_ = json.NewEncoder(w).Encode(out)

		case r.Method == http.MethodPost && r.URL.Path == "/v1/capsules/cap_parent_1/turns":
			w.WriteHeader(fx.CapsuleBusy.Status)
			_ = json.NewEncoder(w).Encode(fx.CapsuleBusy.Body)

		case r.Method == http.MethodPost && r.URL.Path == "/v1/capsules":
			w.WriteHeader(fx.WritableExternalMountRejection.Status)
			_ = json.NewEncoder(w).Encode(fx.WritableExternalMountRejection.Body)

		case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/events"):
			capturedLastEventID = r.Header.Get("Last-Event-ID")
			w.Header().Set("Content-Type", "text/event-stream")
			_, _ = io.WriteString(w, fx.SseCursorAndEvictionGap.RawStream)

		case r.Method == http.MethodPost && r.URL.Path == "/v1/jobs":
			mu.Lock()
			rec, ok := seenJobs[ns+":"+idem]
			if !ok {
				var req karyon.SubmitJobRequest
				_ = json.NewDecoder(r.Body).Decode(&req)
				rec = karyon.JobRunRecord{
					JobID:          "job_best_1",
					Namespace:      ns,
					Status:         "PENDING",
					BudgetPoolID:   "pool_job_best_1",
					Spec:           req.Spec,
					CandidateCount: req.CandidateCount,
				}
				seenJobs[ns+":"+idem] = rec
			}
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(rec)

		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	client := karyon.NewClient(srv.URL, "kry_test_token", fx.NamespaceReplay.Namespace)
	ctx := context.Background()

	// 1. (Namespace, request_id) idempotent replay + 409 conflict
	out1, err := client.ForkCapsuleWithKey(ctx, fx.NamespaceReplay.ParentID, fx.NamespaceReplay.IdempotencyKey, fx.NamespaceReplay.RequestBody)
	if err != nil {
		t.Fatalf("first fork failed: %v", err)
	}
	out2, err := client.ForkCapsuleWithKey(ctx, fx.NamespaceReplay.ParentID, fx.NamespaceReplay.IdempotencyKey, fx.NamespaceReplay.RequestBody)
	if err != nil {
		t.Fatalf("replay fork failed: %v", err)
	}
	if out1.ChildID != out2.ChildID || out1.DecisionSeq != fx.NamespaceReplay.ResponseBody.DecisionSeq {
		t.Fatalf("idempotent replay mismatch: %+v vs %+v", out1, out2)
	}

	diffParams := fx.NamespaceReplay.RequestBody
	diffParams.Label = "branch-conflict"
	_, err = client.ForkCapsuleWithKey(ctx, fx.NamespaceReplay.ParentID, fx.NamespaceReplay.IdempotencyKey, diffParams)
	var apiErr *karyon.APIError
	if !errors.As(err, &apiErr) || !apiErr.IsConflict() {
		t.Fatalf("expected 409 conflict APIError, got %v", err)
	}

	// 2. Queued same-parent Fork
	for i, key := range fx.QueuedSameParentFork.Keys {
		res, err := client.ForkCapsuleWithKey(ctx, fx.QueuedSameParentFork.ParentID, key, karyon.ForkRequestParams{
			ParentID: fx.QueuedSameParentFork.ParentID,
			Label:    key,
		})
		if err != nil {
			t.Fatalf("queued fork %s failed: %v", key, err)
		}
		if res.ChildID != fx.QueuedSameParentFork.ExpectedChildIDs[i] {
			t.Fatalf("expected child %s, got %s", fx.QueuedSameParentFork.ExpectedChildIDs[i], res.ChildID)
		}
	}

	// 3. CapsuleBusy detection
	_, err = client.RunTurn(ctx, "cap_parent_1", "hello")
	if !errors.As(err, &apiErr) || !apiErr.IsCapsuleBusy() {
		t.Fatalf("expected CapsuleBusy error, got %v", err)
	}

	// 4. Writable external mount rejection
	_, err = client.SpawnCapsule(ctx, fx.WritableExternalMountRejection.Spec)
	if !errors.As(err, &apiErr) || apiErr.StatusCode != 400 {
		t.Fatalf("expected 400 writable mount rejection, got %v", err)
	}

	// 5. Go 1.23+ iter.Seq2 SSE streaming with Last-Event-ID + EvictionGap
	var sawGap bool
	var lastSeq uint64
	for ev, err := range client.StreamCapsuleEvents(ctx, "cap_child_1", fx.SseCursorAndEvictionGap.AfterSeq) {
		if err != nil {
			t.Fatalf("stream error: %v", err)
		}
		if dropped, ok := ev.EvictionGapBefore(); ok {
			if dropped != fx.SseCursorAndEvictionGap.ExpectedDroppedBeforeSeq {
				t.Fatalf("unexpected dropped_before_seq: %d", dropped)
			}
			sawGap = true
		}
		lastSeq = ev.Seq
	}
	if capturedLastEventID != "0" || !sawGap || lastSeq != fx.SseCursorAndEvictionGap.ExpectedLastSeq {
		t.Fatalf("SSE assertions failed: lastEventID=%q sawGap=%v lastSeq=%d", capturedLastEventID, sawGap, lastSeq)
	}

	// 6. protectedTestPaths job submit idempotency
	job1, err := client.SubmitJobWithKey(ctx, fx.ProtectedTestPathsJob.RequestBody, fx.ProtectedTestPathsJob.IdempotencyKey)
	if err != nil {
		t.Fatalf("submit job 1 failed: %v", err)
	}
	job2, err := client.SubmitJobWithKey(ctx, fx.ProtectedTestPathsJob.RequestBody, fx.ProtectedTestPathsJob.IdempotencyKey)
	if err != nil {
		t.Fatalf("submit job 2 failed: %v", err)
	}
	if job1.JobID != job2.JobID || len(job1.Spec.ProtectedTestPaths) != 1 || job1.Spec.ProtectedTestPaths[0] != "tests" {
		t.Fatalf("job idempotency/spec mismatch: %+v vs %+v", job1, job2)
	}
}

func TestUploadSnapshotDirPreservesGitFiltersArtifactsAndEnforcesLimit(t *testing.T) {
	dir := t.TempDir()
	mustWrite := func(rel, content string) {
		full := filepath.Join(dir, rel)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	mustWrite(".gitignore", "build_out/\n")
	mustWrite(".git/HEAD", "ref: refs/heads/main\n")
	mustWrite("src/main.go", "package main\n")
	mustWrite("target/debug/bin", "skip-me")
	mustWrite("build_out/app.o", "skip-gitignore")

	var receivedTarGz []byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var err error
		receivedTarGz, err = io.ReadAll(r.Body)
		if err != nil {
			t.Fatal(err)
		}
		_ = json.NewEncoder(w).Encode(karyon.SnapshotUploadResponse{
			SnapshotID:   "snap_test123",
			Sha256:       "deadbeef",
			Bytes:        uint64(len(receivedTarGz)),
			PreservedGit: true,
		})
	}))
	defer srv.Close()

	client := karyon.NewClient(srv.URL, "", "team-sdk")
	resp, err := client.UploadSnapshotDir(context.Background(), dir, karyon.DefaultSnapshotMaxBytes)
	if err != nil {
		t.Fatalf("UploadSnapshotDir failed: %v", err)
	}
	if !resp.PreservedGit {
		t.Fatalf("expected PreservedGit=true")
	}

	gz, err := gzip.NewReader(bytes.NewReader(receivedTarGz))
	if err != nil {
		t.Fatal(err)
	}
	defer gz.Close()
	tr := tar.NewReader(gz)
	files := map[string]bool{}
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		files[hdr.Name] = true
	}
	if !files[".git/HEAD"] || !files["src/main.go"] {
		t.Fatalf("expected .git/HEAD and src/main.go in archive, got %v", files)
	}
	if files["target/debug/bin"] || files["build_out/app.o"] {
		t.Fatalf("expected build artifacts filtered out, got %v", files)
	}

	// Enforce size cap
	_, err = client.UploadSnapshotDir(context.Background(), dir, 16)
	if !errors.Is(err, karyon.ErrSnapshotTooLarge) {
		t.Fatalf("expected ErrSnapshotTooLarge, got %v", err)
	}
}

func TestTimeoutAndGuestUdsClient(t *testing.T) {
	slowSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(150 * time.Millisecond)
		w.WriteHeader(http.StatusOK)
	}))
	defer slowSrv.Close()

	fastClient := karyon.NewClient(slowSrv.URL, "", "team-sdk", karyon.WithTimeout(30*time.Millisecond))
	if _, err := fastClient.ListCapsules(context.Background()); err == nil {
		t.Fatalf("expected timeout error on slow endpoint")
	}

	if runtime.GOOS == "windows" {
		return
	}
	sockPath := filepath.Join(t.TempDir(), "hub.sock")
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatalf("listen unix: %v", err)
	}
	defer ln.Close()

	mux := http.NewServeMux()
	mux.HandleFunc("/v1/capabilities", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"capsuleId":    "cap_guest_1",
			"activeGrants": []any{},
		})
	})
	mux.HandleFunc("/v1/plugins/activate", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusAccepted)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"capabilityId": "git.push",
			"status":       "pending_approval",
			"approvalId":   "apr_1",
		})
	})
	httpSrv := &http.Server{Handler: mux}
	go func() { _ = httpSrv.Serve(ln) }()
	defer httpSrv.Close()

	gc := guest.NewClient(sockPath)
	caps, err := gc.ListCapabilities(context.Background())
	if err != nil || caps["capsuleId"] != "cap_guest_1" {
		t.Fatalf("ListCapabilities failed: %v %+v", err, caps)
	}
	act, err := gc.ActivateCapability(context.Background(), "git.push", map[string]any{"type": "custom", "detail": "refs/heads/agent/*"})
	if err != nil || act["status"] != "pending_approval" {
		t.Fatalf("ActivateCapability failed: %v %+v", err, act)
	}
}

func TestK21GitignoreSnapshotPackingContract(t *testing.T) {
	fx := loadFixtures(t)
	gi := fx.GitignoreSnapshotPacking
	dir := t.TempDir()
	mustWrite := func(rel, content string) {
		full := filepath.Join(dir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	mustWrite(".gitignore", gi.RootGitignore)
	for rel, content := range gi.NestedGitignores {
		mustWrite(rel, content)
	}
	for _, rel := range gi.Files {
		mustWrite(rel, "content:"+rel)
	}

	var receivedTarGz []byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var err error
		receivedTarGz, err = io.ReadAll(r.Body)
		if err != nil {
			t.Fatal(err)
		}
		_ = json.NewEncoder(w).Encode(karyon.SnapshotUploadResponse{
			SnapshotID:   "snap_k21_go",
			Sha256:       "deadbeef",
			Bytes:        uint64(len(receivedTarGz)),
			PreservedGit: true,
		})
	}))
	defer srv.Close()

	client := karyon.NewClient(srv.URL, "", "team-sdk")
	if _, err := client.UploadSnapshotDir(context.Background(), dir, karyon.DefaultSnapshotMaxBytes); err != nil {
		t.Fatalf("UploadSnapshotDir failed: %v", err)
	}

	gz, err := gzip.NewReader(bytes.NewReader(receivedTarGz))
	if err != nil {
		t.Fatal(err)
	}
	defer gz.Close()
	tr := tar.NewReader(gz)
	files := map[string]bool{}
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		files[hdr.Name] = true
	}

	for _, inc := range gi.ExpectedIncluded {
		if !files[inc] {
			t.Fatalf("K21 Go SDK must include %q, got %v", inc, files)
		}
	}
	for _, exc := range gi.ExpectedExcluded {
		if files[exc] {
			t.Fatalf("K21 Go SDK must exclude %q, got %v", exc, files)
		}
	}
}

func writeMockWsFrame(w io.Writer, opcode byte, payload []byte) error {
	hdr := []byte{0x80 | opcode}
	if len(payload) < 126 {
		hdr = append(hdr, byte(len(payload)))
	} else {
		hdr = append(hdr, 126, byte(len(payload)>>8), byte(len(payload)))
	}
	if _, err := w.Write(hdr); err != nil {
		return err
	}
	_, err := w.Write(payload)
	return err
}

func readMockWsFrame(br *bufio.Reader) (byte, []byte, error) {
	var h [2]byte
	if _, err := io.ReadFull(br, h[:]); err != nil {
		return 0, nil, err
	}
	op := h[0] & 0x0f
	masked := (h[1] & 0x80) != 0
	n := int(h[1] & 0x7f)
	if n == 126 {
		var ext [2]byte
		if _, err := io.ReadFull(br, ext[:]); err != nil {
			return 0, nil, err
		}
		n = int(ext[0])<<8 | int(ext[1])
	}
	var mask [4]byte
	if masked {
		if _, err := io.ReadFull(br, mask[:]); err != nil {
			return 0, nil, err
		}
	}
	buf := make([]byte, n)
	if _, err := io.ReadFull(br, buf); err != nil {
		return 0, nil, err
	}
	if masked {
		for i := range buf {
			buf[i] ^= mask[i%4]
		}
	}
	return op, buf, nil
}

type electionTransport func(*http.Request) (*http.Response, error)

func (f electionTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

func electionResponse(status int, body string) *http.Response {
	w := httptest.NewRecorder()
	if status == http.StatusServiceUnavailable {
		w.Header().Set("Retry-After", "1")
	}
	w.WriteHeader(status)
	_, _ = w.WriteString(body)
	return w.Result()
}

func TestElectionWindowReplay(t *testing.T) {
	for _, method := range []string{http.MethodGet, http.MethodPost} {
		t.Run(method, func(t *testing.T) {
			t.Parallel()
			var hosts []string
			job := karyon.SubmitJobRequest{Name: "election"}
			wantBody, err := json.Marshal(job)
			if err != nil {
				t.Fatal(err)
			}
			transport := electionTransport(func(r *http.Request) (*http.Response, error) {
				hosts = append(hosts, r.URL.Host)
				if r.Method != method {
					t.Fatalf("unexpected method %s", r.Method)
				}
				if method == http.MethodPost {
					body, err := io.ReadAll(r.Body)
					_ = r.Body.Close()
					if err != nil || !bytes.Equal(body, wantBody) || r.Header.Get("Idempotency-Key") != "job-key" {
						t.Fatalf("changed replay: %s, %v, %v", body, r.Header, err)
					}
				}
				if len(hosts) <= 4 {
					return electionResponse(503, "electing"), nil
				}
				return electionResponse(200, `{"jobId":"recovered"}`), nil
			})
			c := karyon.NewFailoverClient([]string{"http://a", "http://b"}, "", "",
				karyon.WithHTTPClient(&http.Client{Transport: transport}))
			start := time.Now()
			var got *karyon.JobRunRecord
			if method == http.MethodGet {
				got, err = c.GetJob(context.Background(), "recovered")
			} else {
				got, err = c.SubmitJobWithKey(context.Background(), job, "job-key")
			}
			if err != nil || got.JobID != "recovered" || strings.Join(hosts, "") != "ababa" {
				t.Fatalf("replay across %v: %+v, %v", hosts, got, err)
			}
			if elapsed := time.Since(start); elapsed < time.Second {
				t.Fatalf("two Retry-After sweeps took only %s", elapsed)
			}
		})
	}
}

func TestElectionSingleSeedRetriesTransportAndGateways(t *testing.T) {
	attempts := 0
	transport := electionTransport(func(*http.Request) (*http.Response, error) {
		attempts++
		switch attempts {
		case 1:
			return nil, io.ErrUnexpectedEOF
		case 2:
			return electionResponse(502, ""), nil
		case 3:
			return electionResponse(504, ""), nil
		default:
			return electionResponse(200, "ok"), nil
		}
	})
	c := karyon.NewClient("http://only", "", "", karyon.WithHTTPClient(&http.Client{Transport: transport}))
	start := time.Now()
	seed, err := c.ProbeHealthySeed(context.Background())
	if err != nil || seed != "http://only" || attempts != 4 {
		t.Fatalf("seed=%q after %d attempts: %v", seed, attempts, err)
	}
	if elapsed := time.Since(start); elapsed < 262*time.Millisecond {
		t.Fatalf("backoff below minimum jittered 50+100+200ms: %s", elapsed)
	}
}

func TestElectionImmediateFirstSweep(t *testing.T) {
	for _, failure := range []string{"transport", "503"} {
		t.Run(failure, func(t *testing.T) {
			var hosts []string
			transport := electionTransport(func(r *http.Request) (*http.Response, error) {
				hosts = append(hosts, r.URL.Host)
				if r.URL.Host == "down" {
					if failure == "transport" {
						return nil, io.ErrUnexpectedEOF
					}
					return electionResponse(503, "electing"), nil
				}
				return electionResponse(200, "{}"), nil
			})
			// This budget cannot fit even the smallest jittered backoff.
			c := karyon.NewFailoverClient([]string{"http://down", "http://up"}, "", "",
				karyon.WithHTTPClient(&http.Client{Transport: transport}), karyon.WithFailoverRetryBudget(30*time.Millisecond))
			if _, err := c.GetJob(context.Background(), "job"); err != nil || strings.Join(hosts, ",") != "down,up" || c.ActiveBaseURL() != "http://up" {
				t.Fatalf("first sweep: %v, %v", hosts, err)
			}
		})
	}
}

func TestElectionNeverReplaysUnsafeWritesOrPermanentFailures(t *testing.T) {
	for _, tc := range []struct {
		method string
		status int
	}{
		{"POST", 503}, {"DELETE", 503}, {"GET", 400}, {"GET", 401}, {"GET", 402},
		{"GET", 403}, {"GET", 404}, {"GET", 409}, {"GET", 422}, {"GET", 500},
	} {
		t.Run(fmt.Sprintf("%s-%d", tc.method, tc.status), func(t *testing.T) {
			attempts := 0
			transport := electionTransport(func(r *http.Request) (*http.Response, error) {
				attempts++
				if r.Body != nil {
					_ = r.Body.Close()
				}
				return electionResponse(tc.status, `{"error":"turn_outcome_unknown"}`), nil
			})
			c := karyon.NewFailoverClient([]string{"http://a", "http://b"}, "", "",
				karyon.WithHTTPClient(&http.Client{Transport: transport}), karyon.WithFailoverRetryBudget(100*time.Millisecond))
			var err error
			switch tc.method {
			case "POST":
				_, err = c.RunTurn(context.Background(), "cap", "run")
			case "DELETE":
				err = c.DeleteService(context.Background(), "svc")
			default:
				_, err = c.GetJob(context.Background(), "job")
			}
			var apiErr *karyon.APIError
			if !errors.As(err, &apiErr) || apiErr.StatusCode != tc.status || attempts != 1 {
				t.Fatalf("attempts=%d, err=%v", attempts, err)
			}
		})
	}
}

func TestElectionBackoffRespectsBudgetAndContext(t *testing.T) {
	for _, cancelEarly := range []bool{false, true} {
		ctx, cancel := context.WithCancel(context.Background())
		attempts := 0
		transport := electionTransport(func(*http.Request) (*http.Response, error) {
			attempts++
			if cancelEarly {
				time.AfterFunc(10*time.Millisecond, cancel)
			}
			return electionResponse(503, `{"error":"electing"}`), nil
		})
		c := karyon.NewClient("http://only", "", "", karyon.WithHTTPClient(&http.Client{Transport: transport}),
			karyon.WithFailoverRetryBudget(100*time.Millisecond))
		var err error
		if cancelEarly {
			_, err = c.GetJob(ctx, "job")
		} else {
			// A final 503 must end the stream without another reconnect loop.
			for _, streamErr := range c.StreamCapsuleEventsHA(ctx, "cap", 0) {
				err = streamErr
				break
			}
		}
		cancel()
		if attempts != 1 {
			t.Fatalf("request retried after budget or cancellation: %d attempts", attempts)
		}
		if cancelEarly {
			if !errors.Is(err, context.Canceled) {
				t.Fatalf("expected context cancellation: %v", err)
			}
		} else {
			var apiErr *karyon.APIError
			if !errors.As(err, &apiErr) || apiErr.StatusCode != 503 || apiErr.Message != "electing" {
				t.Fatalf("lost final HTTP error: %v", err)
			}
		}
	}
}

func TestElectionBudgetBoundsRetriesAndTransientBodies(t *testing.T) {
	for _, mode := range []string{"slow retry headers", "stalled 503 body", "long successful body"} {
		t.Run(mode, func(t *testing.T) {
			t.Parallel()
			const budget = 150 * time.Millisecond
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if strings.HasPrefix(r.URL.Path, "/first/") {
					w.WriteHeader(503)
					_, _ = io.WriteString(w, `{"error":"electing"}`)
					if mode == "stalled 503 body" {
						w.(http.Flusher).Flush()
						<-r.Context().Done()
					}
					return
				}
				if mode == "slow retry headers" {
					<-r.Context().Done()
					return
				}
				w.(http.Flusher).Flush()
				time.Sleep(2 * budget)
				_, _ = io.WriteString(w, `{"jobId":"recovered"}`)
			}))
			defer srv.Close()
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			c := karyon.NewFailoverClient([]string{srv.URL + "/first", srv.URL + "/second"}, "", "",
				karyon.WithFailoverRetryBudget(budget))
			got, err := c.GetJob(ctx, "job")
			if mode == "long successful body" {
				if err != nil || got.JobID != "recovered" {
					t.Fatalf("successful response interrupted: %+v, %v", got, err)
				}
				return
			}
			var apiErr *karyon.APIError
			if ctx.Err() != nil || !errors.As(err, &apiErr) || apiErr.StatusCode != 503 || apiErr.Message != "electing" {
				t.Fatalf("expected 503 before caller timeout, got %v (context: %v)", err, ctx.Err())
			}
		})
	}
}

func TestMultiServerFailoverLiveSseServicesAndPty(t *testing.T) {
	fx := loadFixtures(t)
	var srv1 *httptest.Server
	var mu sync.Mutex
	srv2LastEventID := ""
	srv2CapturedSig := ""
	srv2CapturedBody := ""
	srv2Traceparent := ""

	srv1 = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/v1/health":
			w.WriteHeader(http.StatusServiceUnavailable)
		case strings.HasSuffix(r.URL.Path, "/fork"):
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte(`{"error":"leader stepped down"}`))
		case strings.HasSuffix(r.URL.Path, "/events"):
			w.Header().Set("Content-Type", "text/event-stream")
			flusher, _ := w.(http.Flusher)
			_, _ = fmt.Fprintf(w, "id: 1\nevent: agent\ndata: {\"seq\":1,\"namespace\":\"team-ha\",\"capsuleId\":\"cap_ha_1\",\"epoch\":1,\"timestampMs\":1000,\"payload\":{\"type\":\"agent\",\"kind\":\"outputText\",\"text\":\"s1-1\"}}\n\n")
			_, _ = fmt.Fprintf(w, "id: 2\nevent: agent\ndata: {\"seq\":2,\"namespace\":\"team-ha\",\"capsuleId\":\"cap_ha_1\",\"epoch\":1,\"timestampMs\":2000,\"payload\":{\"type\":\"agent\",\"kind\":\"outputText\",\"text\":\"s1-2\"}}\n\n")
			if flusher != nil {
				flusher.Flush()
			}
			// Simulate abrupt SIGKILL of primary seed right after seq 2!
			go srv1.CloseClientConnections()
		default:
			w.WriteHeader(http.StatusServiceUnavailable)
		}
	}))
	defer srv1.Close()

	srv2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		srv2Traceparent = r.Header.Get("traceparent")
		mu.Unlock()
		switch {
		case r.URL.Path == "/v1/health":
			_, _ = w.Write([]byte("ok"))
		case strings.HasSuffix(r.URL.Path, "/fork"):
			_ = json.NewEncoder(w).Encode(fx.NamespaceReplay.ResponseBody)
		case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/events"):
			mu.Lock()
			srv2LastEventID = r.Header.Get("Last-Event-ID")
			mu.Unlock()
			w.Header().Set("Content-Type", "text/event-stream")
			_, _ = fmt.Fprintf(w, "id: 3\nevent: agent\ndata: {\"seq\":3,\"namespace\":\"team-ha\",\"capsuleId\":\"cap_ha_1\",\"epoch\":1,\"timestampMs\":3000,\"payload\":{\"type\":\"agent\",\"kind\":\"outputText\",\"text\":\"s2-3\"}}\n\n")
			_, _ = fmt.Fprintf(w, "id: 4\nevent: agent\ndata: {\"seq\":4,\"namespace\":\"team-ha\",\"capsuleId\":\"cap_ha_1\",\"epoch\":1,\"timestampMs\":4000,\"payload\":{\"type\":\"agent\",\"kind\":\"outputText\",\"text\":\"s2-4\"}}\n\n")
		case r.Method == http.MethodPost && r.URL.Path == "/v1/services":
			body, _ := io.ReadAll(r.Body)
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write(body)
		case r.Method == http.MethodPost && strings.HasPrefix(r.URL.Path, "/v1/services/") && strings.HasSuffix(r.URL.Path, "/events"):
			body, _ := io.ReadAll(r.Body)
			mu.Lock()
			srv2CapturedSig = r.Header.Get("X-Karyon-Signature")
			srv2CapturedBody = string(body)
			mu.Unlock()
			w.WriteHeader(http.StatusAccepted)
			_, _ = w.Write([]byte(`{"accepted":true}`))
		case strings.HasSuffix(r.URL.Path, "/pty"):
			hj, ok := w.(http.Hijacker)
			if !ok {
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
			conn, rw, err := hj.Hijack()
			if err != nil {
				return
			}
			defer conn.Close()
			secKey := r.Header.Get("Sec-WebSocket-Key")
			h := sha1.Sum([]byte(secKey + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
			accept := base64.StdEncoding.EncodeToString(h[:])
			_, _ = fmt.Fprintf(rw, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: %s\r\n\r\n", accept)
			_ = rw.Flush()
			_ = writeMockWsFrame(conn, 0x2, []byte("INIT:"+r.URL.Query().Get("cols")+"x"+r.URL.Query().Get("rows")))
			for {
				op, data, err := readMockWsFrame(rw.Reader)
				if err != nil || op == 0x8 {
					return
				}
				if op == 0x1 {
					_ = writeMockWsFrame(conn, 0x2, append([]byte("CTRL:"), data...))
				} else if op == 0x2 {
					_ = writeMockWsFrame(conn, 0x2, append([]byte("STDIN:"), data...))
				}
			}
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv2.Close()

	tp := "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"
	client := karyon.NewFailoverClient(
		[]string{srv1.URL, srv2.URL},
		"kry_ha_go",
		"team-ha",
		karyon.WithTraceparent(tp),
	)

	// 1. Live SSE stream starts on srv1 -> gets 1, 2 -> srv1 kills connection -> automatically resumes on srv2 with Last-Event-ID: 2!
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	var seqs []uint64
	for ev, err := range client.StreamCapsuleEventsHA(ctx, "cap_ha_1", 0) {
		if err != nil {
			t.Fatalf("StreamCapsuleEventsHA failed: %v", err)
		}
		seqs = append(seqs, ev.Seq)
		if len(seqs) >= 4 {
			break
		}
	}
	if len(seqs) != 4 || seqs[0] != 1 || seqs[1] != 2 || seqs[2] != 3 || seqs[3] != 4 {
		t.Fatalf("expected seamless seqs [1 2 3 4], got %v", seqs)
	}
	mu.Lock()
	gotLEI := srv2LastEventID
	mu.Unlock()
	if gotLEI != "2" {
		t.Fatalf("expected Last-Event-ID=2 on failover replica, got %q", gotLEI)
	}

	// 2. Idempotent Fork fails over across HTTP 503 on srv1 -> succeeds on srv2 with traceparent.
	client2 := karyon.NewFailoverClient(
		[]string{srv1.URL, srv2.URL},
		"kry_ha_go",
		"team-ha",
		karyon.WithTraceparent(tp),
	)
	out, err := client2.ForkCapsuleWithKey(context.Background(), fx.NamespaceReplay.ParentID, fx.NamespaceReplay.IdempotencyKey, fx.NamespaceReplay.RequestBody)
	if err != nil {
		t.Fatalf("idempotent Fork failover failed: %v", err)
	}
	if out.ChildID != fx.NamespaceReplay.ResponseBody.ChildID {
		t.Fatalf("unexpected childId: %s", out.ChildID)
	}
	healthy, err := client2.ProbeHealthySeed(context.Background())
	if err != nil || healthy != srv2.URL {
		t.Fatalf("ProbeHealthySeed expected %s, got %q (err=%v)", srv2.URL, healthy, err)
	}

	// 3. Services CRUD + RFC 2104 HMAC-SHA256 webhook signature verification.
	svc, err := client2.CreateService(context.Background(), map[string]any{"workloadId": "svc-alerts"})
	if err != nil || svc["workloadId"] != "svc-alerts" {
		t.Fatalf("CreateService failed: %v (%v)", err, svc)
	}
	secret := "whsec-contract-test"
	whResp, err := client2.IngestServiceWebhook(context.Background(), "svc-alerts", secret, "evt-go-1", map[string]any{"ok": true})
	if err != nil || whResp["accepted"] != true {
		t.Fatalf("IngestServiceWebhook failed: %v (%v)", err, whResp)
	}
	mu.Lock()
	gotSig, gotBody, gotTP := srv2CapturedSig, srv2CapturedBody, srv2Traceparent
	mu.Unlock()
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(gotBody))
	expectedSig := "sha256=" + hex.EncodeToString(mac.Sum(nil))
	if gotSig != expectedSig {
		t.Fatalf("HMAC mismatch: got %q want %q", gotSig, expectedSig)
	}
	if gotTP != tp {
		t.Fatalf("traceparent mismatch: got %q want %q", gotTP, tp)
	}

	// 4. Zero-dep RFC 6455 OpenPty with failover across srv1 (503) -> srv2 (101 Switching Protocols).
	ptyClient := karyon.NewFailoverClient([]string{srv1.URL, srv2.URL}, "kry_ha_go", "team-ha")
	pty, err := ptyClient.OpenPty(context.Background(), "cap_ha_1", []string{"/bin/sh"}, 100, 30)
	if err != nil {
		t.Fatalf("OpenPty failed: %v", err)
	}
	defer pty.Close()
	initMsg, err := pty.Read()
	if err != nil || string(initMsg) != "INIT:100x30" {
		t.Fatalf("unexpected PTY init: %q (err=%v)", string(initMsg), err)
	}
	if err := pty.Resize(132, 42); err != nil {
		t.Fatalf("PTY Resize failed: %v", err)
	}
	ctrlMsg, err := pty.Read()
	if err != nil || !strings.Contains(string(ctrlMsg), `"cols":132`) {
		t.Fatalf("unexpected PTY resize echo: %q (err=%v)", string(ctrlMsg), err)
	}
	if err := pty.Write([]byte("go-pty-ok")); err != nil {
		t.Fatalf("PTY Write failed: %v", err)
	}
	echoMsg, err := pty.Read()
	if err != nil || string(echoMsg) != "STDIN:go-pty-ok" {
		t.Fatalf("unexpected PTY stdin echo: %q (err=%v)", string(echoMsg), err)
	}
}

func testClusterCertificate(t *testing.T) (tls.Certificate, []byte) {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ca := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Karyon SDK test CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, ca, ca, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leaf := &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "localhost"},
		NotBefore: ca.NotBefore, NotAfter: ca.NotAfter, BasicConstraintsValid: true,
		DNSNames: []string{"localhost"}, IPAddresses: []net.IP{net.ParseIP("127.0.0.1"), net.IPv6loopback},
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leaf, ca, &leafKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{leafDER, caDER}, PrivateKey: leafKey}, caDER
}

func serveRecoveryPty(t *testing.T, w http.ResponseWriter, r *http.Request) {
	t.Helper()
	if r.URL.Query().Get("cols") != "80" || r.URL.Query().Get("rows") != "24" || r.URL.Query().Get("cmd") != `["sh"]` {
		t.Errorf("unexpected PTY query: %s", r.URL.RawQuery)
	}
	conn, rw, err := w.(http.Hijacker).Hijack()
	if err != nil {
		t.Error(err)
		return
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	h := sha1.Sum([]byte(r.Header.Get("Sec-WebSocket-Key") + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
	_, _ = fmt.Fprintf(rw, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: %s\r\n\r\n", base64.StdEncoding.EncodeToString(h[:]))
	if err := rw.Flush(); err != nil {
		t.Error(err)
		return
	}
	for _, expected := range []byte{2, 1} {
		op, data, err := readMockWsFrame(rw.Reader)
		if err != nil || op != expected {
			t.Errorf("PTY frame opcode %d, error %v", op, err)
			return
		}
		if err := writeMockWsFrame(conn, 2, data); err != nil {
			t.Error(err)
			return
		}
	}
}

type snapshotProgress struct {
	firstChunk chan struct{}
	bytes      int
}

func (p *snapshotProgress) Write(data []byte) (int, error) {
	if p.bytes == 0 && len(data) > 0 {
		close(p.firstChunk)
	}
	p.bytes += len(data)
	return len(data), nil
}

func TestRecoveryFailoverStreamingSha256AndCustomCATLS(t *testing.T) {
	fx := loadFixtures(t).RecoveryAndSnapshots
	var snapshot karyon.SnapshotUploadResponse
	if err := json.Unmarshal(fx.SnapshotUploadResponse, &snapshot); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	clusterCert, ca := testClusterCertificate(t)
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca})
	dir := t.TempDir()
	caFile := filepath.Join(dir, "ca.cert.der")
	if err := os.WriteFile(caFile, ca, 0600); err != nil {
		t.Fatal(err)
	}
	seed := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer seed.Close()
	block := bytes.Repeat([]byte("K"), 64*1024)
	const blocks = 64
	largeHash := sha256.New()
	for range blocks {
		largeHash.Write(block)
	}
	progress := &snapshotProgress{firstChunk: make(chan struct{})}
	healthy := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer token" || r.Header.Get("X-Karyon-Namespace") != "team-sdk" {
			t.Errorf("unexpected authentication headers on %s", r.URL)
		}
		key := r.Method + " " + r.URL.EscapedPath()
		var response json.RawMessage
		var expectedBody json.RawMessage
		switch key {
		case "GET /v1/nodes/node%2Feast-1/recovery":
			response = fx.NodeRecovery
		case "POST /v1/nodes/" + fx.NodeID + "/disk-loss":
			expectedBody, response = fx.DiskLossDeclaration, fx.DiskLossReceipt
		case "GET /v1/capsules/" + fx.CapsuleID + "/recovery":
			response = fx.CapsuleRecovery
		case "POST /v1/capsules/" + fx.CapsuleID + "/snapshots":
			response = fx.SnapshotUploadResponse
		case "POST /v1/jobs/" + fx.RetryJobID + "/retry":
			expectedBody, _ = json.Marshal(map[string]string{"parentCapsuleId": fx.ReplacementParentID})
			response = fx.RetryJobResponse
		case "GET /v1/snapshots/" + snapshot.SnapshotID, "GET /v1/jobs/" + fx.RetryJobID + "/archive/snapshot":
			w.Header().Set(fx.SnapshotChecksumHeader, strings.ToUpper(snapshot.Sha256))
			fmt.Fprint(w, fx.SampleSnapshotUTF8)
			return
		case "GET /v1/snapshots/large":
			w.Header().Set(fx.SnapshotChecksumHeader, hex.EncodeToString(largeHash.Sum(nil)))
			_, _ = w.Write(block)
			w.(http.Flusher).Flush()
			select {
			case <-progress.firstChunk:
			case <-time.After(5 * time.Second):
				t.Error("client buffered the response instead of writing the first chunk")
				return
			}
			for i := 1; i < blocks; i++ {
				_, _ = w.Write(block)
			}
			return
		case "GET /v1/snapshots/tampered", "GET /v1/snapshots/missing", "GET /v1/snapshots/invalid":
			if strings.HasSuffix(key, "/tampered") {
				w.Header().Set(fx.SnapshotChecksumHeader, snapshot.Sha256)
			} else if strings.HasSuffix(key, "/invalid") {
				w.Header().Set(fx.SnapshotChecksumHeader, strings.Repeat("z", 64))
			}
			fmt.Fprint(w, "corrupted")
			return
		case "GET /v1/capsules/" + fx.CapsuleID + "/pty":
			serveRecoveryPty(t, w, r)
			return
		default:
			http.NotFound(w, r)
			return
		}
		if expectedBody != nil {
			var got, want any
			if err := json.Unmarshal(expectedBody, &want); err != nil {
				t.Error(err)
			}
			if err := json.NewDecoder(r.Body).Decode(&got); err != nil || !reflect.DeepEqual(want, got) {
				t.Errorf("unexpected body on %s: %v (%v)", key, got, err)
			}
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(response)
	}))
	healthy.TLS = &tls.Config{Certificates: []tls.Certificate{clusterCert}}
	healthy.StartTLS()
	defer healthy.Close()
	untrusted := karyon.NewClient(healthy.URL, "token", "team-sdk", karyon.WithFailoverRetryBudget(100*time.Millisecond))
	if _, err := untrusted.GetNodeRecovery(ctx, fx.EscapedNodeID); err == nil {
		t.Fatal("accepted an untrusted REST certificate")
	}
	if _, err := untrusted.OpenPtyWithClusterCA(ctx, fx.CapsuleID, []string{"sh"}, 80, 24); err == nil {
		t.Fatal("accepted an untrusted PTY certificate")
	}
	// Start each operation on the failing seed. Promoting the second seed after a GET
	// must not mask a POST that does not support replay.
	client := func() *karyon.Client {
		return karyon.NewFailoverClient([]string{seed.URL, healthy.URL}, "token", "team-sdk", karyon.WithClusterCAPEM(caPEM))
	}
	for _, opt := range []karyon.Option{karyon.WithClusterCAPEM(caPEM), karyon.WithClusterCAFile(caFile)} {
		c := karyon.NewFailoverClient([]string{seed.URL, healthy.URL}, "token", "team-sdk", opt)
		node, err := c.GetNodeRecovery(ctx, fx.EscapedNodeID)
		if err != nil || node.Epoch != 7 || node.NodeID != fx.NodeID || c.ActiveBaseURL() != healthy.URL {
			t.Fatalf("node recovery: %+v, %v", node, err)
		}
	}
	for _, invalid := range []karyon.Option{karyon.WithClusterCAPEM(nil), karyon.WithClusterCAFile(filepath.Join(dir, "absent"))} {
		c := karyon.NewClient(seed.URL, "", "", invalid)
		if _, err := c.GetNodeRecovery(ctx, fx.EscapedNodeID); err == nil || !strings.Contains(err.Error(), "cluster CA") {
			t.Fatalf("invalid cluster CA configuration did not fail closed: %v", err)
		}
		if _, err := c.OpenPtyWithClusterCA(ctx, fx.CapsuleID, nil, 80, 24); err == nil || !strings.Contains(err.Error(), "cluster CA") {
			t.Fatalf("invalid PTY configuration: %v", err)
		}
	}
	var declaration struct {
		ExpectedEpoch uint64
		Reason        string
	}
	if err := json.Unmarshal(fx.DiskLossDeclaration, &declaration); err != nil {
		t.Fatal(err)
	}
	receipt, err := client().ConfirmNodeDiskLoss(ctx, fx.NodeID, declaration.ExpectedEpoch, declaration.Reason)
	if err != nil || receipt.NodeEpoch != declaration.ExpectedEpoch || receipt.Reason != declaration.Reason {
		t.Fatalf("disk loss: %+v, %v", receipt, err)
	}
	capsule, err := client().GetCapsuleRecovery(ctx, fx.CapsuleID)
	if err != nil || len(capsule.Artifacts) != 1 || capsule.Artifacts[0].SHA256 != snapshot.Sha256 {
		t.Fatalf("capsule recovery: %+v, %v", capsule, err)
	}
	uploaded, err := client().SnapshotCapsule(ctx, fx.CapsuleID)
	if err != nil || *uploaded != snapshot {
		t.Fatalf("snapshot: %+v, %v", uploaded, err)
	}
	job, err := client().RetryLostJob(ctx, fx.RetryJobID, fx.ReplacementParentID)
	if err != nil || job.Execution == nil || job.Execution.RetryOf == nil || *job.Execution.RetryOf != fx.RetryJobID {
		t.Fatalf("job retry: %+v, %v", job, err)
	}
	for _, download := range []func(io.Writer) error{
		func(w io.Writer) error { return client().DownloadSnapshot(ctx, snapshot.SnapshotID, w) },
		func(w io.Writer) error { return client().DownloadJobSnapshot(ctx, fx.RetryJobID, w) },
	} {
		var dst bytes.Buffer
		if err := download(&dst); err != nil || dst.String() != fx.SampleSnapshotUTF8 {
			t.Fatalf("streamed snapshot: %q, %v", dst.Bytes(), err)
		}
	}
	for _, download := range []func(string) (string, int64, error){
		func(p string) (string, int64, error) {
			return client().DownloadSnapshotToFile(ctx, snapshot.SnapshotID, p)
		},
		func(p string) (string, int64, error) {
			return client().DownloadJobSnapshotToFile(ctx, fx.RetryJobID, p)
		},
	} {
		path := filepath.Join(t.TempDir(), "archive")
		hash, n, err := download(path)
		if err != nil || hash != snapshot.Sha256 || n != int64(len(fx.SampleSnapshotUTF8)) {
			t.Fatalf("file receipt: %q, %d, %v", hash, n, err)
		}
		raw, err := os.ReadFile(path)
		if err != nil || string(raw) != fx.SampleSnapshotUTF8 {
			t.Fatalf("file contents: %q, %v", raw, err)
		}
	}
	if err := client().DownloadSnapshot(ctx, "large", progress); err != nil || progress.bytes != blocks*len(block) {
		t.Fatalf("streaming download: %d bytes, %v", progress.bytes, err)
	}
	for id, want := range map[string]error{
		"tampered": karyon.ErrSnapshotChecksumMismatch,
		"missing":  karyon.ErrInvalidSnapshotChecksumHeader,
		"invalid":  karyon.ErrInvalidSnapshotChecksumHeader,
	} {
		dir := t.TempDir()
		_, _, err := client().DownloadSnapshotToFile(ctx, id, filepath.Join(dir, "archive"))
		if !errors.Is(err, want) {
			t.Fatalf("expected %v for %s, got %v", want, id, err)
		}
		if files, err := os.ReadDir(dir); err != nil || len(files) != 0 {
			t.Fatalf("failed download left partial files: %v, %v", files, err)
		}
	}
	pty, err := client().OpenPtyWithClusterCA(ctx, fx.CapsuleID, []string{"sh"}, 80, 24)
	if err != nil {
		t.Fatal(err)
	}
	defer pty.Close()
	if err := pty.Write([]byte("hello")); err != nil {
		t.Fatal(err)
	}
	if data, err := pty.Read(); err != nil || string(data) != "hello" {
		t.Fatalf("PTY echo: %q, %v", data, err)
	}
	if err := pty.Resize(132, 42); err != nil {
		t.Fatal(err)
	}
	var size struct {
		Type string
		Cols int
		Rows int
	}
	data, err := pty.Read()
	if err != nil || json.Unmarshal(data, &size) != nil || size.Type != "resize" || size.Cols != 132 || size.Rows != 42 {
		t.Fatalf("PTY resize: %q, %v", data, err)
	}
}

func TestOpenAPIContractFixtures(t *testing.T) {
	fx := loadFixtures(t)
	paths := map[string]map[string]any{}
	for path, methods := range fx.OpenAPIRequiredEndpoints {
		paths[path] = map[string]any{}
		for _, method := range methods {
			paths[path][method] = map[string]any{"responses": map[string]any{}}
		}
	}
	schemas := map[string]any{}
	for _, name := range fx.OpenAPIRequiredSchemas {
		schemas[name] = map[string]string{"type": "object"}
	}
	doc := map[string]any{"openapi": "3.1.0", "paths": paths, "components": map[string]any{"schemas": schemas}}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != "/v1/openapi.json" {
			http.NotFound(w, r)
			return
		}
		_ = json.NewEncoder(w).Encode(doc)
	}))
	defer server.Close()
	got, err := karyon.NewClient(server.URL, "", "").GetOpenAPI(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	actualPaths := got["paths"].(map[string]any)
	for path, methods := range fx.OpenAPIRequiredEndpoints {
		for _, method := range methods {
			if actualPaths[path].(map[string]any)[method] == nil {
				t.Errorf("missing %s %s", method, path)
			}
		}
	}
	actualSchemas := got["components"].(map[string]any)["schemas"].(map[string]any)
	for _, name := range fx.OpenAPIRequiredSchemas {
		if actualSchemas[name] == nil {
			t.Errorf("missing schema %s", name)
		}
	}
}
