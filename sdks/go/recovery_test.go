package karyon

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestRecoveryAPIContracts(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		method, path, body, response string
		invoke                       func(*Client) error
	}{
		{"GET", "/v1/nodes/n%2F1/recovery", "", `{"nodeId":"n/1","epoch":7,"state":"temporarilyUnreachable","leaseDeadlineMs":30,"diskLoss":null}`, func(c *Client) error {
			r, e := c.GetNodeRecovery(ctx, "n/1")
			if e == nil && (r.State != RecoveryTemporarilyUnreachable || r.Epoch != 7 || r.DiskLoss != nil) {
				return fmt.Errorf("unexpected recovery %+v", r)
			}
			return e
		}},
		{"POST", "/v1/nodes/n/disk-loss", `{"expectedEpoch":7,"reason":"disk destroyed"}`, `{"nodeId":"n","nodeEpoch":7,"reason":"disk destroyed","confirmedAtMs":40}`, func(c *Client) error {
			r, e := c.ConfirmNodeDiskLoss(ctx, "n", 7, "disk destroyed")
			if e == nil && r.NodeEpoch != 7 {
				return fmt.Errorf("unexpected receipt %+v", r)
			}
			return e
		}},
		{"GET", "/v1/capsules/c/recovery", "", `{"capsuleId":"c","nodeId":"n","nodeEpoch":7,"lifecycle":"faulted","workspaceState":"permanentlyLost","artifacts":[{"snapshotId":"s","sha256":"digest","bytes":15,"downloadPath":"/v1/snapshots/s","recordedAtMs":25}]}`, func(c *Client) error {
			r, e := c.GetCapsuleRecovery(ctx, "c")
			if e == nil && (r.WorkspaceState != RecoveryPermanentlyLost || len(r.Artifacts) != 1 || r.Artifacts[0].SnapshotID != "s") {
				return fmt.Errorf("unexpected capsule %+v", r)
			}
			return e
		}},
		{"POST", "/v1/jobs/original/retry", `{}`, `{"jobId":"new","execution":{"retryOf":"original"}}`, func(c *Client) error {
			r, e := c.RetryLostJob(ctx, "original", "")
			if e == nil && (r.JobID != "new" || r.Execution == nil || r.Execution.RetryOf == nil || *r.Execution.RetryOf != "original") {
				return fmt.Errorf("unexpected successor %+v", r)
			}
			return e
		}},
		{"POST", "/v1/jobs/original/retry", `{"parentCapsuleId":"parent"}`, `{"jobId":"new"}`, func(c *Client) error { _, e := c.RetryLostJob(ctx, "original", "parent"); return e }},
		{"POST", "/v1/capsules/c/snapshots", "", `{"snapshotId":"s","sha256":"d","bytes":1,"preservedGit":true}`, func(c *Client) error {
			r, e := c.SnapshotCapsule(ctx, "c")
			if e == nil && r.SnapshotID != "s" {
				return fmt.Errorf("unexpected snapshot %+v", r)
			}
			return e
		}},
	} {
		t.Run(tc.method+" "+tc.path, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.EscapedPath() != tc.path || r.Method != tc.method || r.Header.Get("Authorization") != "Bearer test" || r.Header.Get("X-Karyon-Namespace") != "team" {
					t.Errorf("unexpected request %s %s", r.Method, r.URL)
				}
				if tc.body != "" {
					var raw json.RawMessage
					if e := json.NewDecoder(r.Body).Decode(&raw); e != nil || string(raw) != tc.body {
						t.Errorf("body %s: %v", raw, e)
					}
				}
				w.Header().Set("Content-Type", "application/json")
				fmt.Fprint(w, tc.response)
			}))
			defer srv.Close()
			if e := tc.invoke(NewClient(srv.URL, "test", "team")); e != nil {
				t.Fatal(e)
			}
		})
	}
}

func TestDownloadSnapshotChecksDigest(t *testing.T) {
	payload := []byte("published snapshot")
	sum := sha256.Sum256(payload)
	for _, tc := range []struct {
		header string
		valid  bool
	}{{hex.EncodeToString(sum[:]), true}, {"", false}, {"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", false}} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.EscapedPath() != "/v1/snapshots/snap_test" {
				t.Errorf("unexpected path %s", r.URL)
			}
			w.Header().Set("X-Karyon-Sha256", tc.header)
			_, _ = w.Write(payload)
		}))
		var dst bytes.Buffer
		err := NewClient(srv.URL, "", "").DownloadSnapshot(context.Background(), "snap_test", &dst)
		srv.Close()
		if tc.valid && (err != nil || !bytes.Equal(dst.Bytes(), payload)) {
			t.Fatalf("valid snapshot: %v", err)
		}
		if !tc.valid && err == nil {
			t.Fatalf("accepted invalid hash %q", tc.header)
		}
	}
}

func TestDownloadJobSnapshot(t *testing.T) {
	payload := []byte("winner")
	sum := sha256.Sum256(payload)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.EscapedPath() != "/v1/jobs/test%2Fjob/archive/snapshot" {
			t.Errorf("unexpected request %s %s", r.Method, r.URL)
		}
		w.Header().Set("X-Karyon-Sha256", hex.EncodeToString(sum[:]))
		_, _ = w.Write(payload)
	}))
	defer srv.Close()
	var dst bytes.Buffer
	err := NewClient(srv.URL, "", "").DownloadJobSnapshot(context.Background(), "test/job", &dst)
	if err != nil || !bytes.Equal(dst.Bytes(), payload) {
		t.Fatalf("archive = %q; err = %v", dst.Bytes(), err)
	}
}
