package karyon

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"iter"
	"net/http"
	"strings"
	"time"
)

// SseFrame is a single parsed Server-Sent Events message.
type SseFrame struct {
	ID    string
	Event string
	Data  string
}

// ParseSseFrames lazily decodes a text/event-stream reader into an iter.Seq2 sequence.
func ParseSseFrames(ctx context.Context, r io.Reader) iter.Seq2[SseFrame, error] {
	return parseSseFrames(ctx, r, true)
}

func parseSseFrames(ctx context.Context, r io.Reader, flushAtEOF bool) iter.Seq2[SseFrame, error] {
	return func(yield func(SseFrame, error) bool) {
		scanner := bufio.NewScanner(r)
		// Allow large event frames up to 4 MiB.
		scanner.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)

		var id, event string
		var dataLines []string

		flush := func() bool {
			if id == "" && event == "" && len(dataLines) == 0 {
				return true
			}
			frame := SseFrame{
				ID:    id,
				Event: event,
				Data:  strings.Join(dataLines, "\n"),
			}
			id, event = "", ""
			dataLines = dataLines[:0]
			return yield(frame, nil)
		}

		for scanner.Scan() {
			if err := ctx.Err(); err != nil {
				yield(SseFrame{}, err)
				return
			}
			line := strings.TrimSuffix(scanner.Text(), "\r")
			if line == "" {
				if !flush() {
					return
				}
				continue
			}
			if strings.HasPrefix(line, ":") {
				continue
			}
			switch {
			case strings.HasPrefix(line, "id:"):
				id = strings.TrimSpace(strings.TrimPrefix(line, "id:"))
			case strings.HasPrefix(line, "event:"):
				event = strings.TrimSpace(strings.TrimPrefix(line, "event:"))
			case strings.HasPrefix(line, "data:"):
				dataLines = append(dataLines, strings.TrimLeft(strings.TrimPrefix(line, "data:"), " "))
			}
		}

		if err := scanner.Err(); err != nil {
			yield(SseFrame{}, err)
			return
		}
		if flushAtEOF {
			_ = flush()
		}
	}
}

// DecodeEventStream streams KaryonEvents from an SSE body using Go 1.23+ iter.Seq2.
func DecodeEventStream(ctx context.Context, r io.Reader) iter.Seq2[KaryonEvent, error] {
	return decodeEventStream[KaryonEvent](ctx, r, false)
}

func decodeEventStream[T any](ctx context.Context, r io.Reader, replayGaps bool) iter.Seq2[T, error] {
	return func(yield func(T, error) bool) {
		var zero T
		for frame, err := range parseSseFrames(ctx, r, !replayGaps) {
			// Approval transitions are durable. On a gap or an interrupted
			// frame, reconnect at the last delivered decision.
			if replayGaps && (err != nil || frame.Event == "evictionGap") {
				return
			}
			if err != nil {
				yield(zero, err)
				return
			}
			if strings.TrimSpace(frame.Data) == "" {
				continue
			}
			var ev T
			if err := json.Unmarshal([]byte(frame.Data), &ev); err != nil {
				yield(zero, err)
				return
			}
			if !yield(ev, nil) {
				return
			}
		}
	}
}

// StreamApprovalEvents replays approval transitions after the exclusive cursor.
func (c *Client) StreamApprovalEvents(ctx context.Context, afterSeq uint64) iter.Seq2[ApprovalEvent, error] {
	return streamEvents[ApprovalEvent](ctx, c, "/v1/approvals/events", afterSeq)
}

// StreamApprovalEventsHA follows approval transitions and resumes across seeds
// using the last delivered sequence as Last-Event-ID.
func (c *Client) StreamApprovalEventsHA(ctx context.Context, afterSeq uint64) iter.Seq2[ApprovalEvent, error] {
	return followEvents[ApprovalEvent](ctx, c, "/v1/approvals/events", afterSeq, true)
}

func (c *Client) openEventStream(ctx context.Context, path string, cursor uint64) (*http.Response, string, error) {
	var seed string
	resp, err := c.sendWithFailover(ctx, true, func(base string) (*http.Request, error) {
		seed = base
		req, err := c.newRequestOnBase(ctx, base, http.MethodGet, path, nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set("Accept", "text/event-stream")
		req.Header.Set("Last-Event-ID", formatAfterSeq(cursor))
		return req, nil
	})
	return resp, seed, err
}

// A parallel request may already have found a new leader during the stream.
func (c *Client) rotateStreamSeed(disconnected string) {
	seeds := c.seeds()
	c.seedMu.Lock()
	defer c.seedMu.Unlock()
	if len(seeds) > 1 && seeds[c.activeSeed] == disconnected {
		c.activeSeed = (c.activeSeed + 1) % len(seeds)
		c.BaseURL = seeds[c.activeSeed]
	}
}

func streamEvents[T any](ctx context.Context, c *Client, path string, afterSeq uint64) iter.Seq2[T, error] {
	return func(yield func(T, error) bool) {
		var zero T
		resp, _, err := c.openEventStream(ctx, path, afterSeq)
		if err != nil {
			yield(zero, err)
			return
		}
		defer resp.Body.Close()
		if err := checkResponse(resp); err != nil {
			yield(zero, err)
			return
		}
		decodeEventStream[T](ctx, resp.Body, false)(yield)
	}
}

func (ev KaryonEvent) sequence() uint64   { return ev.Seq }
func (ev ApprovalEvent) sequence() uint64 { return ev.Seq }

func followEvents[T interface{ sequence() uint64 }](ctx context.Context, c *Client, path string, afterSeq uint64, replayGaps bool) iter.Seq2[T, error] {
	return func(yield func(T, error) bool) {
		var zero T
		cursor := afterSeq
		seeds := c.seeds()
		failures := 0
		for ctx.Err() == nil {
			resp, seed, err := c.openEventStream(ctx, path+"?follow=true", cursor)
			if err != nil {
				// Keep the capsule stream's existing reconnect policy. For
				// approvals the election window already covered all seeds.
				failures++
				if replayGaps || failures >= len(seeds)*3 || ctx.Err() != nil {
					yield(zero, err)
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
				yield(zero, err)
				return
			}
			failures = 0
			for ev, err := range decodeEventStream[T](ctx, resp.Body, replayGaps) {
				if err != nil {
					if replayGaps {
						_ = resp.Body.Close()
						yield(zero, err)
						return
					}
					break
				}
				if replayGaps && ev.sequence() <= cursor {
					continue
				}
				cursor = max(cursor, ev.sequence())
				if !yield(ev, nil) {
					_ = resp.Body.Close()
					return
				}
			}
			_ = resp.Body.Close()
			if ctx.Err() != nil {
				return
			}
			c.rotateStreamSeed(seed)
			select {
			case <-ctx.Done():
				return
			case <-time.After(30 * time.Millisecond):
			}
		}
	}
}
