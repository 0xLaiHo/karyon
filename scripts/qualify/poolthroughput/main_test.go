package main

import (
	"encoding/csv"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"os"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestRequestTimings(t *testing.T) {
	seen := make(chan string, 2)
	target := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen <- r.Header.Get("X-Karyon-Trace-Id")
		time.Sleep(10 * time.Millisecond)
		w.WriteHeader(http.StatusOK)
	}))
	defer target.Close()
	client := target.Client()
	if _, _, err := request(client, "token", target.URL, nil, nil); err != nil {
		t.Fatal(err)
	}
	if id := <-seen; id != "" {
		t.Fatal("untraced request carried a trace id")
	}
	spans := make([]requestSpan, 1)
	spans[0].start = time.Now()
	spans[0].id = 0x0123456789abcdef
	status, _, err := request(client, "token", target.URL, []byte("{}"), &spans[0])
	if err != nil || status != 200 {
		t.Fatalf("%v %v", status, err)
	}
	f, err := os.CreateTemp(t.TempDir(), "path")
	if err != nil {
		t.Fatal(err)
	}
	if err := writeSpans(f, spans); err != nil {
		t.Fatal(err)
	}
	input, err := os.Open(f.Name())
	if err != nil {
		t.Fatal(err)
	}
	defer input.Close()
	rows, err := csv.NewReader(input).ReadAll()
	if err != nil || len(rows) != 2 {
		t.Fatalf("%v %v", rows, err)
	}
	row := rows[1]
	if id := <-seen; id != "0123456789abcdef" || row[1] != id || row[2] != "true" {
		t.Fatalf("%v %q", row, id)
	}
	var times []int
	for _, value := range row[3:7] {
		n, err := strconv.Atoi(value)
		if err != nil {
			t.Fatal(err)
		}
		times = append(times, n)
	}
	if len(times) != 4 || times[0] < 0 || times[1] < times[0] || times[2] < times[1] || times[3]-times[2] < 9000 {
		t.Fatal(times)
	}
}

func TestColdTLSReuseAndReconnect(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", "1")
		w.WriteHeader(http.StatusOK)
		w.(http.Flusher).Flush()
		time.Sleep(10 * time.Millisecond)
		w.Write([]byte("x"))
	}))
	defer server.Close()
	client := server.Client()
	client.Transport.(*http.Transport).DialContext = traceDial
	spans := make([]requestSpan, 3)
	for i := range spans {
		if i == 2 {
			client.CloseIdleConnections()
		}
		spans[i].start = time.Now()
		if _, _, err := request(client, "secret", server.URL, nil, &spans[i]); err != nil {
			t.Fatal(err)
		}
	}
	f, err := os.CreateTemp(t.TempDir(), "trace")
	if err != nil {
		t.Fatal(err)
	}
	if err = writeSpans(f, spans); err != nil {
		t.Fatal(err)
	}
	reader, err := os.Open(f.Name())
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	rows, err := csv.NewReader(reader).ReadAll()
	if err != nil || len(rows) != 4 {
		t.Fatal(err, rows)
	}
	if got := strings.Join(rows[0][:7], ","); got != "id,trace_id,reused,get_us,got_us,written_us,first_us" {
		t.Fatal(got)
	}
	var last int
	for i, row := range rows[1:] {
		metrics := map[string]int{}
		for j, v := range row[7:] {
			n, err := strconv.Atoi(v)
			if err != nil {
				t.Fatal(err)
			}
			metrics[rows[0][j+7]] = n
		}
		cold := i != 1
		if id := metrics["conn_id"]; id == 0 || (last != id) != cold {
			t.Fatalf("connection id/reuse mismatch, request %d: %v", i, metrics)
		}
		last = metrics["conn_id"]
		if (row[2] == "false") != cold || metrics["attempts"] != 1 {
			t.Fatal(row)
		}
		if (metrics["tls_done_us"] != 0) != cold || metrics["tls_version"] < 771 || metrics["tls_resumed"] != 0 {
			t.Fatal(metrics)
		}
		if cold && (metrics["connected_us"] == 0 || metrics["connected_us"] > metrics["tls_start_us"] || metrics["tls_start_us"] > metrics["tls_done_us"]) {
			t.Fatal(metrics)
		}
		if metrics["socket_write_us"] == 0 || metrics["socket_written_us"] < metrics["socket_write_us"] ||
			metrics["socket_first_us"] == 0 || metrics["headers_us"] < metrics["socket_first_us"] ||
			metrics["body_us"] < metrics["headers_us"] || metrics["body_us"]-metrics["socket_write_us"] < 9000 {
			t.Fatal(metrics)
		}
		if runtime.GOOS == "linux" && runtime.GOARCH != "386" {
			if metrics["tcp_before"] != 1 || metrics["tcp_after"] != 1 || metrics["rtt_before_us"] == 0 ||
				metrics["rtt_after_us"] == 0 || metrics["rto_before_us"] == 0 || metrics["rto_after_us"] == 0 ||
				metrics["retrans_after"] < metrics["retrans_before"] {
				t.Fatal(metrics)
			}
		}
	}
}

func TestTruncatedResponseReconnects(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/drop" {
			w.Header().Set("Content-Length", "50")
		}
		w.Write([]byte("short"))
	}))
	defer server.Close()
	client := server.Client()
	client.Transport.(*http.Transport).DialContext = traceDial
	failed := requestSpan{start: time.Now()}
	_, _, err := request(client, "secret", server.URL+"/drop", nil, &failed)
	if !errors.Is(err, io.ErrUnexpectedEOF) || failed.connID == 0 || failed.headers == 0 || failed.body < failed.headers {
		t.Fatal(err, failed)
	}
	recovered := requestSpan{start: time.Now()}
	_, _, err = request(client, "secret", server.URL, nil, &recovered)
	if err != nil || recovered.connID == failed.connID || recovered.reused || recovered.tlsDone == 0 {
		t.Fatal(err, recovered)
	}
}

type lateFailure struct{ hooks *httptrace.ClientTrace }

func (r *lateFailure) RoundTrip(req *http.Request) (*http.Response, error) {
	r.hooks = httptrace.ContextClientTrace(req.Context())
	return nil, io.ErrClosedPipe
}

func TestLateCallbacksDoNotChangeFailedRequest(t *testing.T) {
	transport := &lateFailure{}
	client := &http.Client{Transport: transport}
	failed := requestSpan{start: time.Now()}
	_, _, err := request(client, "secret", "https://example.invalid", nil, &failed)
	if !errors.Is(err, io.ErrClosedPipe) {
		t.Fatal(err)
	}
	saved := failed
	transport.hooks.GetConn("")
	transport.hooks.GotConn(httptrace.GotConnInfo{Reused: true})
	transport.hooks.WroteRequest(httptrace.WroteRequestInfo{})
	transport.hooks.GotFirstResponseByte()
	if saved != failed {
		t.Fatal("late callback mutated serialized timing values")
	}
}
