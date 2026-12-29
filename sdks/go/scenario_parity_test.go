package karyon_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"reflect"
	"testing"

	karyon "github.com/karyon-sh/karyon-go"
)

// Keep the wire JSON independent of the SDK models so missing fields are visible.
type scenarioEndpoint struct {
	Method, Path, IdempotencyKey string
	RequestBody, ResponseBody    json.RawMessage
	ResponseStatus               int
}

type scenarioParityFixture struct {
	ForkMany struct {
		scenarioEndpoint
		ListPath       string
		CapsuleRecords json.RawMessage
	}
	ApprovalEvents struct {
		Method, Path, RawStream string
		AfterSeq                uint64
		Deny                    scenarioEndpoint
	}
	Grants struct {
		scenarioEndpoint
		Revoke scenarioEndpoint
	}
	BudgetPools struct {
		scenarioEndpoint
		Get scenarioEndpoint
	}
	Audit, MatrixJob scenarioEndpoint
	PortForward      struct {
		Method, Path, Upgrade, FrameType string
		PayloadBytes                     []byte
	}
}

func loadScenarioParity(t *testing.T) scenarioParityFixture {
	t.Helper()
	return loadFixtures(t).ScenarioParity
}

func decodeScenario[T any](t *testing.T, raw json.RawMessage) T {
	t.Helper()
	var v T
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatalf("decode %s: %v", raw, err)
	}
	return v
}

func checkScenarioJSON(t *testing.T, got any, want json.RawMessage) {
	t.Helper()
	raw, err := json.Marshal(got)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(decodeScenario[any](t, raw), decodeScenario[any](t, want)) {
		t.Fatalf("got %s, want %s", raw, want)
	}
}

// Each step is one HTTP attempt, including any retries during an election.
func scenarioClient(t *testing.T, steps ...scenarioEndpoint) *karyon.Client {
	t.Helper()
	calls := 0
	t.Cleanup(func() {
		if calls != len(steps) {
			t.Errorf("got %d HTTP attempts, want %d", calls, len(steps))
		}
	})
	transport := electionTransport(func(r *http.Request) (*http.Response, error) {
		if calls >= len(steps) {
			t.Fatalf("unexpected request %s %s", r.Method, r.URL)
		}
		step := steps[calls]
		calls++
		_, hasKey := r.Header["Idempotency-Key"]
		if r.Method != step.Method || r.URL.RequestURI() != step.Path ||
			hasKey != (step.IdempotencyKey != "") || r.Header.Get("Idempotency-Key") != step.IdempotencyKey ||
			r.Header.Get("Authorization") != "Bearer token" || r.Header.Get("X-Karyon-Namespace") != "team-sdk" {
			t.Fatalf("step %d: unexpected %s %s %v", calls, r.Method, r.URL, r.Header)
		}
		if r.Body != nil {
			defer r.Body.Close()
			body, err := io.ReadAll(r.Body)
			if err != nil || r.Header.Get("Content-Type") != "application/json" {
				t.Fatalf("step %d: reading JSON body: %v, %v", calls, err, r.Header)
			}
			checkScenarioJSON(t, json.RawMessage(body), step.RequestBody)
		} else if step.RequestBody != nil {
			t.Fatalf("step %d: missing body", calls)
		}
		status := step.ResponseStatus
		if status == 0 {
			status = http.StatusOK
		}
		body := string(step.ResponseBody)
		if body == "null" {
			body = ""
		}
		return electionResponse(status, body), nil
	})
	return karyon.NewFailoverClient([]string{"http://primary", "http://replica"}, "token", "team-sdk",
		karyon.WithHTTPClient(&http.Client{Transport: transport}))
}

func TestForkManyAndBranchLabels(t *testing.T) {
	fx := loadScenarioParity(t).ForkMany
	params := decodeScenario[karyon.ForkManyRequestParams](t, fx.RequestBody)
	election := fx.scenarioEndpoint
	election.ResponseStatus = http.StatusBadGateway
	client := scenarioClient(t, election, fx.scenarioEndpoint,
		scenarioEndpoint{Method: "GET", Path: fx.ListPath, ResponseBody: fx.CapsuleRecords})
	ctx := context.Background()
	out, err := client.ForkManyCapsulesWithKey(ctx, params.ParentID, fx.IdempotencyKey, params)
	if err != nil {
		t.Fatal(err)
	}
	checkScenarioJSON(t, out, fx.ResponseBody)
	if client.ActiveBaseURL() != "http://replica" || len(out.Children) != int(params.Count) || out.SealedGenerationID == "" {
		t.Fatalf("unexpected fork outcome on %s: %+v", client.ActiveBaseURL(), out)
	}
	records, err := client.ListCapsules(ctx)
	if err != nil {
		t.Fatal(err)
	}
	checkScenarioJSON(t, records, fx.CapsuleRecords)
	for i, record := range records {
		if record.BranchLabel == nil || *record.BranchLabel != fmt.Sprintf("%s-%d", params.Label, i) ||
			record.CapsuleID != out.Children[i].ChildID || record.BudgetPoolID != out.BudgetPoolID {
			t.Fatalf("unexpected child %d: %+v", i, record)
		}
	}
}

func TestGrantLifecycleAndDenyApproval(t *testing.T) {
	fx := loadScenarioParity(t)
	deny := fx.ApprovalEvents.Deny
	client := scenarioClient(t, fx.Grants.scenarioEndpoint, fx.Grants.Revoke, deny)
	grant := decodeScenario[karyon.CapabilityGrant](t, fx.Grants.RequestBody)
	ctx := context.Background()
	if err := client.IssueGrant(ctx, grant.CapsuleID, grant); err != nil {
		t.Fatal(err)
	}
	if err := client.RevokeGrant(ctx, grant.CapsuleID, grant.GrantID); err != nil {
		t.Fatal(err)
	}
	req, err := client.DenyApproval(ctx, "approval_2")
	if err != nil {
		t.Fatal(err)
	}
	checkScenarioJSON(t, req, deny.ResponseBody)
	if req.Status != "DENIED" || req.Scope["kind"] != "generic" || req.Scope["resource"] != grant.Scope.Resource {
		t.Fatalf("denied request: %+v", req)
	}
}

func TestCreateAndGetBudgetPool(t *testing.T) {
	fx := loadScenarioParity(t).BudgetPools
	spec := decodeScenario[karyon.BudgetPoolSpec](t, fx.RequestBody)
	client := scenarioClient(t, fx.scenarioEndpoint, fx.Get)
	ctx := context.Background()
	pool, err := client.CreateBudgetPool(ctx, spec)
	if err != nil {
		t.Fatal(err)
	}
	checkScenarioJSON(t, pool, fx.ResponseBody)
	got, err := client.GetBudgetPool(ctx, pool.PoolID)
	if err != nil || got.PoolID != spec.PoolID || got.AvailableMicroUsd != spec.MaxCostMicroUsd ||
		got.PendingUnknownMicroUsd != 0 || got.PendingUnknownSpends == nil || got.ActiveSlices == nil {
		t.Fatalf("budget pool detail: %+v, %v", got, err)
	}
}

func TestListAuditEvents(t *testing.T) {
	fx := loadScenarioParity(t).Audit
	election := fx
	election.ResponseStatus = http.StatusGatewayTimeout
	firstPage := scenarioEndpoint{Method: "GET", Path: "/v1/audit", ResponseBody: json.RawMessage(
		`{"events":[],"checkpoint":{"archivedThroughSeq":7,"checkpointHash":"previous","archivedAtMs":42,"archiveCutpointId":"cut"},"chainValid":false,"headHash":null,"chainError":"gap"}`)}
	client := scenarioClient(t, election, fx, firstPage)
	ctx := context.Background()
	after, limit := uint64(0), 200
	page, err := client.ListAuditEvents(ctx, &after, &limit)
	if err != nil {
		t.Fatal(err)
	}
	checkScenarioJSON(t, page, fx.ResponseBody)
	if !page.ChainValid || len(page.Events) != 2 || page.Events[1].PrevHash != page.Events[0].EntryHash ||
		page.HeadHash == nil || *page.HeadHash != page.Events[1].EntryHash || client.ActiveBaseURL() != "http://replica" {
		t.Fatalf("unexpected audit page: %+v", page)
	}
	page, err = client.ListAuditEvents(ctx, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	checkScenarioJSON(t, page, firstPage.ResponseBody)
}

func TestMatrixJobSubmitAndGet(t *testing.T) {
	fx := loadScenarioParity(t).MatrixJob
	req := decodeScenario[karyon.SubmitJobRequest](t, fx.RequestBody)
	client := scenarioClient(t, fx, scenarioEndpoint{Method: "GET", Path: fx.Path + "/job_matrix_1", ResponseBody: fx.ResponseBody})
	ctx := context.Background()
	job, err := client.SubmitJobWithKey(ctx, req, fx.IdempotencyKey)
	if err != nil {
		t.Fatal(err)
	}
	checkScenarioJSON(t, job, fx.ResponseBody)
	got, err := client.GetJob(ctx, job.JobID)
	if err != nil || !reflect.DeepEqual(job, got) || len(got.Verifications) != 2 ||
		got.WinningCandidateIndex == nil || *got.WinningCandidateIndex != 1 {
		t.Fatalf("job: %+v, %v", got, err)
	}
	winner := got.Verifications[*got.WinningCandidateIndex]
	if winner.Label == nil || *winner.Label != "thorough" || winner.Score == nil || *winner.Score != 0.95 ||
		winner.Metrics["coverage"] != 0.96 || winner.SpentMicroUSD != 3750 || !winner.MountedROVerified {
		t.Fatalf("winning verification: %+v", winner)
	}
}

func TestOptionalScenarioFields(t *testing.T) {
	checkScenarioJSON(t, karyon.CandidateTurn{Prompt: "run"}, json.RawMessage(`{"prompt":"run"}`))
	checkScenarioJSON(t, karyon.CandidateTurn{Prompt: "run", Args: []string{}}, json.RawMessage(`{"prompt":"run","args":[]}`))
	checkScenarioJSON(t, karyon.GrantScope{Kind: "git", Repo: "repo", RefPatterns: []string{"main"}},
		json.RawMessage(`{"kind":"git","repo":"repo","refPatterns":["main"],"allowForce":false,"allowDelete":false}`))
}

func TestUnkeyedScenarioWritesAreNotReplayed(t *testing.T) {
	ctx := context.Background()
	fx := loadScenarioParity(t)
	grant := decodeScenario[karyon.CapabilityGrant](t, fx.Grants.RequestBody)
	params := decodeScenario[karyon.ForkManyRequestParams](t, fx.ForkMany.RequestBody)
	job := decodeScenario[karyon.SubmitJobRequest](t, fx.MatrixJob.RequestBody)
	for _, tc := range []struct {
		step scenarioEndpoint
		call func(*karyon.Client) error
	}{
		{fx.Grants.scenarioEndpoint, func(c *karyon.Client) error { return c.IssueGrant(ctx, grant.CapsuleID, grant) }},
		{fx.Grants.Revoke, func(c *karyon.Client) error { return c.RevokeGrant(ctx, grant.CapsuleID, grant.GrantID) }},
		{fx.ApprovalEvents.Deny, func(c *karyon.Client) error { _, err := c.DenyApproval(ctx, "approval_2"); return err }},
		{fx.ForkMany.scenarioEndpoint, func(c *karyon.Client) error {
			_, err := c.ForkManyCapsulesWithKey(ctx, params.ParentID, "", params)
			return err
		}},
		{fx.MatrixJob, func(c *karyon.Client) error {
			_, err := c.SubmitJobWithKey(ctx, job, "  ")
			return err
		}},
	} {
		t.Run(tc.step.Path, func(t *testing.T) {
			step := tc.step
			step.IdempotencyKey = ""
			step.ResponseStatus = http.StatusServiceUnavailable
			var apiErr *karyon.APIError
			err := tc.call(scenarioClient(t, step))
			if !errors.As(err, &apiErr) || apiErr.StatusCode != step.ResponseStatus {
				t.Fatalf("expected 503, got %v", err)
			}
		})
	}
}

func TestDenyApprovalDoesNotReplayOnTransportFailureOrRedirect(t *testing.T) {
	for _, mode := range []string{"transport", "redirect"} {
		t.Run(mode, func(t *testing.T) {
			calls := 0
			transport := electionTransport(func(r *http.Request) (*http.Response, error) {
				calls++
				if r.URL.EscapedPath() != "/v1/approvals/a%2Fb/deny" || calls > 1 {
					t.Fatalf("unexpected call %d: %s", calls, r.URL)
				}
				if mode == "transport" {
					return nil, io.ErrUnexpectedEOF
				}
				resp := electionResponse(http.StatusTemporaryRedirect, "")
				resp.Header.Set("Location", "http://replica/v1/approvals/a%2Fb/deny")
				return resp, nil
			})
			client := karyon.NewFailoverClient([]string{"http://primary", "http://replica"}, "", "",
				karyon.WithHTTPClient(&http.Client{Transport: transport}))
			_, err := client.DenyApproval(context.Background(), "a/b")
			if err == nil || calls != 1 {
				t.Fatalf("denial returned %v after %d calls", err, calls)
			}
		})
	}
}

func TestBudgetPoolLostAcknowledgementUsesOnlyReads(t *testing.T) {
	fx := loadScenarioParity(t).BudgetPools
	spec := decodeScenario[karyon.BudgetPoolSpec](t, fx.RequestBody)
	lost := fx.scenarioEndpoint
	lost.ResponseStatus = http.StatusGatewayTimeout
	ctx := context.Background()
	t.Run("matching pool", func(t *testing.T) {
		client := scenarioClient(t, lost, fx.Get)
		pool, err := client.CreateBudgetPool(ctx, spec)
		if err != nil || pool.AvailableMicroUsd != spec.MaxCostMicroUsd {
			t.Fatalf("read after lost acknowledgement: %+v, %v", pool, err)
		}
	})
	t.Run("missing pool", func(t *testing.T) {
		missing := fx.Get
		missing.ResponseStatus = http.StatusNotFound
		_, err := scenarioClient(t, lost, missing).CreateBudgetPool(ctx, spec)
		if !errors.Is(err, karyon.ErrBudgetPoolOutcomeUnknown) {
			t.Fatalf("expected unknown outcome, got %v", err)
		}
	})
	t.Run("mismatched pool", func(t *testing.T) {
		different := fx.Get
		different.ResponseBody = json.RawMessage(`{"poolId":"pool_shared_1","namespace":"team-sdk","maxCostMicroUsd":1,"pricingVersion":"v0"}`)
		_, err := scenarioClient(t, lost, different).CreateBudgetPool(ctx, spec)
		var apiErr *karyon.APIError
		if !errors.As(err, &apiErr) || !apiErr.IsConflict() {
			t.Fatalf("expected conflict, got %v", err)
		}
	})
}
