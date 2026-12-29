package karyon_test

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	karyon "github.com/karyon-sh/karyon-go"
)

func TestStreamApprovalEvents(t *testing.T) {
	fx := loadScenarioParity(t).ApprovalEvents
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != fx.Method || r.RequestURI != strings.TrimSuffix(fx.Path, "?follow=true") ||
			r.Header.Get("Accept") != "text/event-stream" || r.Header.Get("Last-Event-ID") != strconv.FormatUint(fx.AfterSeq, 10) {
			t.Errorf("unexpected approval replay request: %s %s %v", r.Method, r.URL, r.Header)
		}
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w, fx.RawStream)
	}))
	defer srv.Close()

	var got []karyon.ApprovalEvent
	client := karyon.NewClient(srv.URL, "", "team-sdk")
	for ev, err := range client.StreamApprovalEvents(context.Background(), fx.AfterSeq) {
		if err != nil {
			t.Fatal(err)
		}
		got = append(got, ev)
	}
	if len(got) != 2 || got[0].Seq != 1 || got[0].Kind != "approvalParked" || got[0].Status != "PENDING" ||
		got[0].ApprovalID != "approval_1" || got[0].CapsuleID != "cap_child_1" || got[0].Namespace != "team-sdk" ||
		got[0].CapabilityID != "mcp:ops.ack" || got[0].TimestampMs != 1700000000001 ||
		got[1].Seq != 2 || got[1].Kind != "approvalApproved" || got[1].Status != "APPROVED" ||
		got[1].Detail["grantId"] != "grant_approved" {
		t.Fatalf("unexpected approval transitions: %+v", got)
	}
}

func TestStreamApprovalEventsHA(t *testing.T) {
	fx := loadScenarioParity(t).ApprovalEvents
	first, _, ok := strings.Cut(fx.RawStream, "\n\n")
	if !ok {
		t.Fatal("expected multiple approval frames")
	}
	for _, tc := range []struct{ name, tail string }{
		{"disconnect", ""},
		{"partial frame", "id: 2\ndata: {\"seq\":"},
		{"eviction", "id: 3\nevent: evictionGap\ndata: {\"seq\":3}\n\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			seed := func(cursor uint64, stream string) string {
				srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					if r.Method != fx.Method || r.RequestURI != fx.Path || r.Header.Get("Accept") != "text/event-stream" ||
						r.Header.Get("Last-Event-ID") != strconv.FormatUint(cursor, 10) {
						t.Errorf("expected approval stream after %d, got %s %s %v", cursor, r.Method, r.URL, r.Header)
					}
					w.Header().Set("Content-Type", "text/event-stream")
					_, _ = io.WriteString(w, stream)
				}))
				t.Cleanup(srv.Close)
				return srv.URL
			}
			primary := seed(fx.AfterSeq, first+"\n\n"+tc.tail)
			// The replica repeats the last decision. Only seq 2 is new.
			replica := seed(1, fx.RawStream)
			client := karyon.NewFailoverClient([]string{primary, replica}, "", "team-sdk")
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			var got []karyon.ApprovalEvent
			for ev, err := range client.StreamApprovalEventsHA(ctx, fx.AfterSeq) {
				if err != nil {
					t.Fatal(err)
				}
				got = append(got, ev)
				if len(got) == 2 {
					break
				}
			}
			if len(got) != 2 || got[0].Seq != 1 || got[1].Seq != 2 || got[1].Status != "APPROVED" ||
				client.ActiveBaseURL() != replica {
				t.Fatalf("unexpected approvals after failover: %+v", got)
			}
		})
	}
}

func TestApprovalResumeKeepsNewlyPromotedSeed(t *testing.T) {
	fx := loadScenarioParity(t).ApprovalEvents
	first, rest, _ := strings.Cut(fx.RawStream, "\n\n")
	transport := electionTransport(func(r *http.Request) (*http.Response, error) {
		if r.URL.Path == "/v1/health" {
			if r.URL.Host == "primary" {
				return electionResponse(503, ""), nil
			}
			return electionResponse(200, "ok"), nil
		}
		if r.Header.Get("Last-Event-ID") == "0" {
			return electionResponse(200, first+"\n\n"), nil
		}
		if r.URL.Host != "replica" || r.Header.Get("Last-Event-ID") != "1" {
			t.Fatalf("resumed on %s with %v", r.URL.Host, r.Header)
		}
		return electionResponse(200, rest), nil
	})
	client := karyon.NewFailoverClient([]string{"http://primary", "http://replica"}, "", "",
		karyon.WithHTTPClient(&http.Client{Transport: transport}))
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	for ev, err := range client.StreamApprovalEventsHA(ctx, fx.AfterSeq) {
		if err != nil {
			t.Fatal(err)
		}
		if ev.Seq == 2 {
			return
		}
		// Another call promotes the replica while the stream is still open.
		if _, err := client.ProbeHealthySeed(ctx); err != nil {
			t.Fatal(err)
		}
	}
	t.Fatal("missing resumed approval")
}

func TestApprovalStreamStopsOnPermanentErrors(t *testing.T) {
	for _, status := range []int{http.StatusForbidden, http.StatusOK} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			attempts := 0
			transport := electionTransport(func(r *http.Request) (*http.Response, error) {
				attempts++
				return electionResponse(status, "data: invalid\n\n"), nil
			})
			client := karyon.NewClient("http://one", "", "", karyon.WithHTTPClient(&http.Client{Transport: transport}))
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			var got error
			for _, err := range client.StreamApprovalEventsHA(ctx, 0) {
				got = err
			}
			var apiErr *karyon.APIError
			var syntaxErr *json.SyntaxError
			if attempts != 1 || (status == http.StatusForbidden && (!errors.As(got, &apiErr) || apiErr.StatusCode != status)) ||
				(status == http.StatusOK && !errors.As(got, &syntaxErr)) {
				t.Fatalf("expected a terminal error after one attempt, got %v in %d attempts", got, attempts)
			}
		})
	}
}
