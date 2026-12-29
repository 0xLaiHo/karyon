export interface SseFrame {
  id?: string;
  event?: string;
  data: string;
}

/**
 * Incrementally parses a Web Streams `ReadableStream<Uint8Array>` (`text/event-stream`)
 * into discrete SSE frames across arbitrary chunk boundaries.
 */
export async function* parseSseStream(
  stream: ReadableStream<Uint8Array>,
  flushAtEof = true,
): AsyncGenerator<SseFrame, void, void> {
  const reader = stream.getReader();
  const decoder = new TextDecoder("utf-8");
  let buffer = "";
  let id: string | undefined;
  let event: string | undefined;
  let dataLines: string[] = [];

  const flushFrame = (): SseFrame | null => {
    if (id === undefined && event === undefined && dataLines.length === 0) {
      return null;
    }
    const frame: SseFrame = {
      ...(id !== undefined ? { id } : {}),
      ...(event !== undefined ? { event } : {}),
      data: dataLines.join("\n"),
    };
    id = undefined;
    event = undefined;
    dataLines = [];
    return frame;
  };

  try {
    while (true) {
      const { value, done } = await reader.read();
      if (done) {
        buffer += decoder.decode();
        break;
      }
      buffer += decoder.decode(value, { stream: true });

      let nlIndex = buffer.indexOf("\n");
      while (nlIndex !== -1) {
        const rawLine = buffer.slice(0, nlIndex).replace(/\r$/, "");
        buffer = buffer.slice(nlIndex + 1);

        if (rawLine === "") {
          const frame = flushFrame();
          if (frame) yield frame;
        } else if (!rawLine.startsWith(":")) {
          if (rawLine.startsWith("id:")) {
            id = rawLine.slice(3).trim();
          } else if (rawLine.startsWith("event:")) {
            event = rawLine.slice(6).trim();
          } else if (rawLine.startsWith("data:")) {
            dataLines.push(rawLine.slice(5).replace(/^ /, ""));
          }
        }
        nlIndex = buffer.indexOf("\n");
      }
    }

    // A live connection can end mid-frame. Resume from the last complete event.
    if (!flushAtEof) return;
    if (buffer.length > 0) {
      const tail = buffer.replace(/\r$/, "");
      if (tail.startsWith("data:")) {
        dataLines.push(tail.slice(5).replace(/^ /, ""));
      }
    }
    const last = flushFrame();
    if (last) yield last;
  } finally {
    reader.releaseLock();
  }
}
