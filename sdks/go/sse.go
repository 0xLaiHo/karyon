package karyon

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"iter"
	"strings"
)

// SseFrame is a single parsed Server-Sent Events message.
type SseFrame struct {
	ID    string
	Event string
	Data  string
}

// ParseSseFrames lazily decodes a text/event-stream reader into an iter.Seq2 sequence.
func ParseSseFrames(ctx context.Context, r io.Reader) iter.Seq2[SseFrame, error] {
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
		_ = flush()
	}
}

// DecodeEventStream streams KaryonEvents from an SSE body using Go 1.23+ iter.Seq2.
func DecodeEventStream(ctx context.Context, r io.Reader) iter.Seq2[KaryonEvent, error] {
	return func(yield func(KaryonEvent, error) bool) {
		for frame, err := range ParseSseFrames(ctx, r) {
			if err != nil {
				yield(KaryonEvent{}, err)
				return
			}
			if strings.TrimSpace(frame.Data) == "" {
				continue
			}
			var ev KaryonEvent
			if err := json.Unmarshal([]byte(frame.Data), &ev); err != nil {
				yield(KaryonEvent{}, err)
				return
			}
			if !yield(ev, nil) {
				return
			}
		}
	}
}
