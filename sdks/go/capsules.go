package karyon

import (
	"context"
	"io"
	"iter"
	"net/http"
	"net/url"
	"time"
)

func (c *Client) SpawnCapsule(ctx context.Context, spec CapsuleSpec) (*AcquireResponse, error) {
	return c.SpawnCapsuleWithKey(ctx, spec, "")
}

func (c *Client) SpawnCapsuleWithKey(ctx context.Context, spec CapsuleSpec, idempotencyKey string) (*AcquireResponse, error) {
	headers := map[string]string{}
	if idempotencyKey != "" {
		headers["Idempotency-Key"] = idempotencyKey
	}
	var out AcquireResponse
	if err := c.doJSON(ctx, http.MethodPost, "/v1/capsules", headers, spec, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func (c *Client) GetCapsule(ctx context.Context, capsuleID string) (*CapsuleRecord, error) {
	var out CapsuleRecord
	if err := c.doJSON(ctx, http.MethodGet, "/v1/capsules/"+url.PathEscape(capsuleID), nil, nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func (c *Client) ListCapsules(ctx context.Context) ([]CapsuleRecord, error) {
	var out []CapsuleRecord
	if err := c.doJSON(ctx, http.MethodGet, "/v1/capsules", nil, nil, &out); err != nil {
		return nil, err
	}
	return out, nil
}

func (c *Client) ForkCapsuleWithKey(ctx context.Context, parentID, idempotencyKey string, params ForkRequestParams) (*ForkOutcome, error) {
	headers := map[string]string{"Idempotency-Key": idempotencyKey}
	var out ForkOutcome
	if err := c.doJSON(ctx, http.MethodPost, "/v1/capsules/"+url.PathEscape(parentID)+"/fork", headers, params, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func (c *Client) RunTurn(ctx context.Context, capsuleID, prompt string) (*TurnResponse, error) {
	var out TurnResponse
	body := map[string]any{"prompt": prompt}
	if err := c.doJSON(ctx, http.MethodPost, "/v1/capsules/"+url.PathEscape(capsuleID)+"/turns", nil, body, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func (c *Client) ExecCommand(ctx context.Context, capsuleID string, command []string) (*ExecResponse, error) {
	var out ExecResponse
	body := map[string]any{"command": command}
	if err := c.doJSON(ctx, http.MethodPost, "/v1/capsules/"+url.PathEscape(capsuleID)+"/exec", nil, body, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func (c *Client) ReadFile(ctx context.Context, capsuleID, relPath string) ([]byte, error) {
	path := "/v1/capsules/" + url.PathEscape(capsuleID) + "/files?path=" + url.QueryEscape(relPath)
	resp, err := c.doRawWithFailover(ctx, http.MethodGet, path, nil, nil, true)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if err := checkResponse(resp); err != nil {
		return nil, err
	}
	return io.ReadAll(resp.Body)
}

func (c *Client) WriteFile(ctx context.Context, capsuleID, relPath string, content []byte) error {
	path := "/v1/capsules/" + url.PathEscape(capsuleID) + "/files?path=" + url.QueryEscape(relPath)
	resp, err := c.doRawWithFailover(ctx, http.MethodPut, path, nil, content, true)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	return checkResponse(resp)
}

// StreamCapsuleEvents connects to GET /v1/capsules/{id}/events with Last-Event-ID
// and yields decoded KaryonEvents via a Go 1.23+ iter.Seq2 stream.
func (c *Client) StreamCapsuleEvents(ctx context.Context, capsuleID string, afterSeq uint64) iter.Seq2[KaryonEvent, error] {
	return func(yield func(KaryonEvent, error) bool) {
		path := "/v1/capsules/" + url.PathEscape(capsuleID) + "/events"
		resp, err := c.doRawWithFailover(ctx, http.MethodGet, path, map[string]string{
			"Accept":        "text/event-stream",
			"Last-Event-ID": formatAfterSeq(afterSeq),
		}, nil, true)
		if err != nil {
			yield(KaryonEvent{}, err)
			return
		}
		defer resp.Body.Close()

		if err := checkResponse(resp); err != nil {
			yield(KaryonEvent{}, err)
			return
		}
		for ev, err := range DecodeEventStream(ctx, resp.Body) {
			if !yield(ev, err) {
				return
			}
			if err != nil {
				return
			}
		}
	}
}

// StreamCapsuleEventsHA opens a long-lived ?follow=true SSE stream that tracks Last-Event-ID
// and automatically fails over across all configured BaseURLs when a primary server drops.
func (c *Client) StreamCapsuleEventsHA(ctx context.Context, capsuleID string, afterSeq uint64) iter.Seq2[KaryonEvent, error] {
	return func(yield func(KaryonEvent, error) bool) {
		cursor := afterSeq
		path := "/v1/capsules/" + url.PathEscape(capsuleID) + "/events?follow=true"
		seeds := c.seeds()
		maxFailures := len(seeds) * 3
		if maxFailures < 3 {
			maxFailures = 3
		}
		failures := 0

		for {
			if ctx.Err() != nil {
				return
			}
			resp, err := c.doRawWithFailover(ctx, http.MethodGet, path, map[string]string{
				"Accept":        "text/event-stream",
				"Last-Event-ID": formatAfterSeq(cursor),
			}, nil, true)
			if err != nil {
				failures++
				if failures >= maxFailures || ctx.Err() != nil {
					yield(KaryonEvent{}, err)
					return
				}
				select {
				case <-ctx.Done():
					return
				case <-time.After(40 * time.Millisecond):
				}
				continue
			}

			if err := checkResponse(resp); err != nil {
				_ = resp.Body.Close()
				yield(KaryonEvent{}, err)
				return
			}
			failures = 0
			for ev, decErr := range DecodeEventStream(ctx, resp.Body) {
				if decErr != nil {
					break
				}
				if ev.Seq > cursor {
					cursor = ev.Seq
				}
				if !yield(ev, nil) {
					_ = resp.Body.Close()
					return
				}
			}
			_ = resp.Body.Close()

			// Rotate to next seed replica and seamlessly resume from Last-Event-ID = cursor.
			if len(seeds) > 1 {
				c.seedMu.RLock()
				next := (c.activeSeed + 1) % len(seeds)
				c.seedMu.RUnlock()
				c.setActiveSeed(next)
			}
			select {
			case <-ctx.Done():
				return
			case <-time.After(30 * time.Millisecond):
			}
		}
	}
}

func (c *Client) ReleaseCapsule(ctx context.Context, capsuleID string) (*ReleaseResponse, error) {
	var out ReleaseResponse
	if err := c.doJSON(ctx, http.MethodPost, "/v1/capsules/"+url.PathEscape(capsuleID)+"/release", nil, nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}
