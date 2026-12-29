// Build in this directory with GO111MODULE=off GOOS=linux go build -o poolthroughput .
// Run on a test node with /etc/karyon/{cluster.json,tls/ca.pem,admin.key}.
// Each run creates persistent pools. Use a fresh prefix and audit all replicas separately.
package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/netip"
	"os"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type spec struct {
	ID        string `json:"poolId"`
	Namespace string `json:"namespace"`
	Limit     int    `json:"maxCostMicroUsd"`
	Pricing   string `json:"pricingVersion"`
}

type state struct {
	spec
	Spent *int `json:"spentMicroUsd"`
	Held  *int `json:"heldMicroUsd"`
}

type sample struct {
	status  int
	elapsed time.Duration
	offset  time.Duration
	lag     time.Duration
	err     error
}

func writeTrace(file *os.File, results []sample) error {
	w := bufio.NewWriter(file)
	fmt.Fprintln(w, "id,start_us,latency_us,status,ok,lag_us")
	for i, r := range results {
		ok := 0
		if r.err == nil {
			ok = 1
		}
		fmt.Fprintf(w, "%d,%d,%d,%d,%d,%d\n", i, r.offset.Microseconds(), r.elapsed.Microseconds(), r.status, ok, r.lag.Microseconds())
	}
	if err := w.Flush(); err != nil {
		file.Close()
		return err
	}
	return file.Close()
}

// Only traced HTTP/1 clients wrap the encrypted TCP stream. A single request
// owns a socket until the response body is read or the request fails.
type tracedConn struct {
	net.Conn
	id      uint64
	current atomic.Pointer[requestProbe]
}

var nextConn atomic.Uint64

func traceDial(ctx context.Context, network, addr string) (net.Conn, error) {
	c, err := (&net.Dialer{}).DialContext(ctx, network, addr)
	if err != nil {
		return nil, err
	}
	return &tracedConn{Conn: c, id: nextConn.Add(1)}, nil
}

func (c *tracedConn) Write(b []byte) (int, error) {
	p := c.current.Load()
	if p != nil {
		p.record(func(s *requestSpan, t int64) {
			if s.connID == c.id && s.socketWrite == 0 {
				s.socketWrite = t
			}
		})
	}
	n, err := c.Conn.Write(b)
	if p != nil && n > 0 {
		p.record(func(s *requestSpan, t int64) {
			if s.connID == c.id && s.socketWritten == 0 {
				s.socketWritten = t
			}
		})
	}
	return n, err
}

func (c *tracedConn) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	// The HTTP transport may have started this read while the socket was idle.
	if p := c.current.Load(); p != nil && n > 0 {
		p.record(func(s *requestSpan, t int64) {
			if s.connID == c.id && s.socketWrite != 0 && s.socketFirst == 0 {
				s.socketFirst = t
			}
		})
	}
	return n, err
}

type tcpSample struct {
	ok, rtt, rto, retrans uint32
}

// Times are monotonic microseconds since the worker started this request,
// except for idle duration and kernel RTT/RTO. Socket timestamps describe
// encrypted bytes. A TLS control record can precede the HTTP response.
// Compare cumulative retransmits only when both TCP samples are valid.
type requestSpan struct {
	id            uint64
	start         time.Time
	worker        int
	attempts      int
	headers, body int64
	requestAttempt
}
type requestAttempt struct {
	get, got, wrote, first                      int64
	reused                                      bool
	connID                                      uint64
	idle, connect, connected, tlsStart, tlsDone int64
	version                                     uint16
	resumed                                     int
	socketWrite, socketWritten, socketFirst     int64
	before, after                               tcpSample
}

// Hooks may run after a failed Do. Detach the row before the caller can
// serialize it. No live socket is retained in the per-request result array.
type requestProbe struct {
	mu   sync.Mutex
	span *requestSpan
	conn *tracedConn
}

func (p *requestProbe) record(set func(*requestSpan, int64)) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if s := p.span; s != nil {
		set(s, time.Since(s.start).Microseconds())
	}
}

func (p *requestProbe) finish() {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.conn != nil {
		p.conn.current.CompareAndSwap(p, nil)
		p.span.after = sampleTCP(p.conn.Conn)
	}
	p.span = nil
}

func (p *requestProbe) attach(req *http.Request) *http.Request {
	s := p.span
	req.Header.Set("X-Karyon-Trace-Id", fmt.Sprintf("%016x", s.id))
	mark := func(dst *int64) { p.record(func(_ *requestSpan, t int64) { *dst = t }) }
	hooks := &httptrace.ClientTrace{
		GetConn: func(string) {
			p.record(func(s *requestSpan, t int64) {
				// A retry can leave the previous transport's read loop running.
				if p.conn != nil {
					p.conn.current.CompareAndSwap(p, nil)
					p.conn = nil
				}
				if s.attempts != 0 {
					s.requestAttempt = requestAttempt{}
				}
				s.get = t
			})
		},
		ConnectStart:      func(string, string) { mark(&s.connect) },
		ConnectDone:       func(string, string, error) { mark(&s.connected) },
		TLSHandshakeStart: func() { mark(&s.tlsStart) },
		TLSHandshakeDone:  func(tls.ConnectionState, error) { mark(&s.tlsDone) },
		GotConn: func(info httptrace.GotConnInfo) {
			p.record(func(s *requestSpan, t int64) {
				s.attempts++
				s.got, s.reused, s.idle = t, info.Reused, info.IdleTime.Microseconds()
				c := info.Conn
				if secure, ok := c.(*tls.Conn); ok {
					state := secure.ConnectionState()
					s.version = state.Version
					if state.DidResume {
						s.resumed = 1
					}
					c = secure.NetConn()
				}
				p.conn, _ = c.(*tracedConn)
				if p.conn != nil {
					s.connID = p.conn.id
					s.before = sampleTCP(p.conn.Conn)
					p.conn.current.Store(p)
				}
			})
		},
		WroteRequest: func(w httptrace.WroteRequestInfo) {
			if w.Err == nil {
				mark(&s.wrote)
			}
		},
		GotFirstResponseByte: func() { mark(&s.first) },
	}
	return req.WithContext(httptrace.WithClientTrace(req.Context(), hooks))
}

func writeSpans(f *os.File, spans []requestSpan) error {
	w := bufio.NewWriter(f)
	fmt.Fprintln(w, "id,trace_id,reused,get_us,got_us,written_us,first_us,worker,conn_id,attempts,idle_us,"+
		"connect_us,connected_us,tls_start_us,tls_done_us,tls_version,tls_resumed,"+
		"socket_write_us,socket_written_us,socket_first_us,headers_us,body_us,"+
		"tcp_before,rtt_before_us,rto_before_us,retrans_before,tcp_after,rtt_after_us,rto_after_us,retrans_after")
	for i := range spans {
		s := &spans[i]
		fmt.Fprintf(w, "%d,%016x,%t,%d,%d,%d,%d,%d,%d,%d,%d,%d,%d,%d,%d,%d,%d,%d,%d,%d,%d,%d,%d,%d,%d,%d,%d,%d,%d,%d\n",
			i, s.id, s.reused, s.get, s.got, s.wrote, s.first, s.worker, s.connID, s.attempts, s.idle,
			s.connect, s.connected, s.tlsStart, s.tlsDone, s.version, s.resumed,
			s.socketWrite, s.socketWritten, s.socketFirst, s.headers, s.body,
			s.before.ok, s.before.rtt, s.before.rto, s.before.retrans, s.after.ok, s.after.rtt, s.after.rto, s.after.retrans)
	}
	if err := w.Flush(); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

func request(client *http.Client, token, url string, payload []byte, span *requestSpan) (int, []byte, error) {
	method := http.MethodGet
	if payload != nil {
		method = http.MethodPost
	}
	req, err := http.NewRequest(method, url, bytes.NewReader(payload))
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	if span != nil {
		probe := &requestProbe{span: span}
		req = probe.attach(req)
		defer probe.finish()
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	if span != nil {
		span.headers = time.Since(span.start).Microseconds()
	}
	raw, err := io.ReadAll(resp.Body)
	if span != nil {
		span.body = time.Since(span.start).Microseconds()
	}
	if err == nil && resp.StatusCode != http.StatusOK {
		err = fmt.Errorf("%s HTTP %d", url, resp.StatusCode)
	}
	return resp.StatusCode, raw, err
}

func create(client *http.Client, token, host string, specs []spec, batch bool, span *requestSpan) (int, error) {
	url := host + "/v1/budget-pools"
	var body any = specs[0]
	if batch {
		url += ":batch"
		body = map[string][]spec{"pools": specs}
	}
	payload, err := json.Marshal(body)
	if err != nil {
		return 0, err
	}
	status, raw, err := request(client, token, url, payload, span)
	if err != nil {
		return status, err
	}
	var response struct {
		Pools []state `json:"pools"`
	}
	if batch {
		err = json.Unmarshal(raw, &response)
	} else {
		response.Pools = make([]state, 1)
		err = json.Unmarshal(raw, &response.Pools[0])
	}
	if err != nil {
		return status, err
	}
	if len(response.Pools) != len(specs) {
		return status, fmt.Errorf("got %d pools, want %d", len(response.Pools), len(specs))
	}
	for i, got := range response.Pools {
		if got.spec != specs[i] || got.Spent == nil || *got.Spent != 0 || got.Held == nil || *got.Held != 0 {
			return status, fmt.Errorf("unexpected state for %s", specs[i].ID)
		}
	}
	return status, nil
}

func read(path string) []byte {
	b, err := os.ReadFile("/etc/karyon/" + path)
	if err != nil {
		fail(err)
	}
	return b
}

func fail(err error) {
	json.NewEncoder(os.Stdout).Encode(map[string]any{"errors": 1, "error": err.Error()})
	os.Exit(1)
}

func main() {
	var prefix, target, trace, requestTrace string
	var count, concurrency, batch, rate, warmups int
	var coldTrace bool
	flag.StringVar(&prefix, "prefix", "", "unique persistent pool ID prefix")
	flag.IntVar(&count, "count", 15000, "total distinct pools")
	flag.IntVar(&concurrency, "concurrency", 64, "concurrent HTTP workers")
	flag.IntVar(&batch, "batch", 1, "pools per request up to 1024, 1 uses the single API")
	flag.StringVar(&target, "target", "all", "all (round robin), c1, c2 or c3")
	flag.StringVar(&trace, "trace", "", "new CSV file for per-request timings after the run")
	flag.IntVar(&rate, "rate", 0, "offered requests per second, 0 runs as fast as possible")
	flag.IntVar(&warmups, "warmups", 0, "max workers establishing TLS connections at once, 0 uses all workers")
	flag.StringVar(&requestTrace, "request-trace", "", "new CSV for HTTP timing and server trace IDs, requires -trace and -batch 1")
	flag.BoolVar(&coldTrace, "cold-trace", false, "skip all connection warmups so first requests include TCP and TLS setup, requires -request-trace")
	flag.Parse()
	if coldTrace && requestTrace == "" {
		fail(fmt.Errorf("-cold-trace requires -request-trace"))
	}
	if requestTrace != "" && (batch != 1 || trace == "" || trace == requestTrace) {
		fail(fmt.Errorf("request tracing requires batch 1 and a distinct -trace file"))
	}
	if !regexp.MustCompile(`^[A-Za-z0-9_-]{1,48}$`).MatchString(prefix) ||
		count < 1 || batch < 1 || batch > 1024 || concurrency < 1 || concurrency > 4096 || rate < 0 || warmups < 0 || flag.NArg() != 0 {
		fail(fmt.Errorf("use a fresh ASCII prefix, positive count, batch 1 to 1024, 1 to 4096 workers and nonnegative rate"))
	}
	roots := x509.NewCertPool()
	token := strings.TrimSpace(string(read("admin.key")))
	if !roots.AppendCertsFromPEM(read("tls/ca.pem")) || token == "" {
		fail(fmt.Errorf("invalid CA or missing token"))
	}
	var cluster map[string]string
	if err := json.Unmarshal(read("cluster.json"), &cluster); err != nil {
		fail(err)
	}
	var hosts []string
	for _, name := range []string{"c1", "c2", "c3"} {
		if target != "all" && target != name {
			continue
		}
		ip, err := netip.ParseAddr(cluster[name])
		host := "https://" + ip.String() + ":8080"
		if err != nil || !ip.Is4() || slices.Contains(hosts, host) {
			fail(fmt.Errorf("invalid or repeated address for %s", name))
		}
		hosts = append(hosts, host)
	}
	if len(hosts) == 0 {
		fail(fmt.Errorf("invalid target"))
	}
	nonce := make([]byte, 8)
	if _, err := rand.Read(nonce); err != nil {
		fail(err)
	}
	pricing := fmt.Sprintf("stress-%x", nonce)
	results := make([]sample, 1+(count-1)/batch)
	workers := min(concurrency, len(results))
	if coldTrace {
		warmups = 0
	} else if warmups == 0 || warmups > workers {
		warmups = workers
	}
	slots := make(chan struct{}, warmups)
	clients := make([]*http.Client, workers)
	warmup := make(chan error, workers)
	var wg sync.WaitGroup
	for i := range clients {
		transport := &http.Transport{
			TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12},
			MaxConnsPerHost: 1, DisableCompression: true,
		}
		if requestTrace != "" {
			transport.DialContext = traceDial
		}
		client := &http.Client{
			Transport:     transport,
			Timeout:       10 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		}
		clients[i] = client
		if coldTrace {
			continue
		}
		slots <- struct{}{}
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer func() { <-slots }()
			for _, host := range hosts {
				if _, _, err := request(client, token, host+"/readyz", nil, nil); err != nil {
					warmup <- err
					return
				}
			}
		}()
	}
	wg.Wait()
	close(warmup)
	if err := <-warmup; err != nil {
		fail(err)
	}
	var traceFile *os.File
	if trace != "" {
		file, err := os.OpenFile(trace, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0600)
		if err != nil {
			fail(err)
		}
		traceFile = file
	}
	var spans []requestSpan
	var spanFile *os.File
	if requestTrace != "" {
		f, err := os.OpenFile(requestTrace, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0600)
		if err != nil {
			fail(err)
		}
		spanFile = f
		spans = make([]requestSpan, len(results))
	}
	var next atomic.Int64
	start := time.Now()
	for worker, client := range clients {
		wg.Add(1)
		go func(worker int, client *http.Client) {
			defer wg.Done()
			for {
				id := int(next.Add(1)) - 1
				if id >= len(results) {
					return
				}
				var due, lag time.Duration
				if rate > 0 {
					due = time.Duration(id) * time.Second / time.Duration(rate)
					time.Sleep(due - time.Since(start))
				}
				begin := time.Now()
				if rate > 0 {
					lag = begin.Sub(start) - due
				}
				first := id * batch
				specs := make([]spec, min(batch, count-first))
				for i := range specs {
					specs[i] = spec{fmt.Sprintf("%s-%06d", prefix, first+i), "default", 12121 + first + i, pricing}
				}
				var span *requestSpan
				if spans != nil {
					span = &spans[id]
					span.id = binary.BigEndian.Uint64(nonce) ^ uint64(id)
					span.start = begin
					span.worker = worker + 1
				}
				status, err := create(client, token, hosts[id%len(hosts)], specs, batch > 1, span)
				results[id] = sample{status: status, elapsed: time.Since(begin), offset: begin.Sub(start), lag: lag, err: err}
			}
		}(worker, client)
	}
	wg.Wait()
	seconds := time.Since(start).Seconds()
	if spanFile != nil {
		if err := writeSpans(spanFile, spans); err != nil {
			fail(err)
		}
	}
	if traceFile != nil {
		if err := writeTrace(traceFile, results); err != nil {
			fail(err)
		}
	}
	statuses := map[int]int{}
	latency := make([]time.Duration, len(results))
	confirmed, errors, firstError := 0, 0, ""
	for i, r := range results {
		statuses[r.status]++
		latency[i] = r.elapsed
		if r.err == nil {
			confirmed += min(batch, count-i*batch)
		} else {
			errors++
			if firstError == "" {
				firstError = r.err.Error()
			}
		}
	}
	slices.Sort(latency)
	ms := func(permille int) float64 {
		return float64(latency[(permille*len(latency)-1)/1000]) / float64(time.Millisecond)
	}
	summary := map[string]any{
		"prefix": prefix, "pricingVersion": pricing, "count": count,
		"started_unix_us": start.UnixMicro(),
		"target":          target, "concurrency": concurrency, "workers": workers, "batch": batch,
		"confirmed": confirmed, "requests": len(results), "statuses": statuses,
		"errors": errors, "first_error": firstError, "seconds": seconds,
		"rate": rate, "warmups": warmups, "pools_per_sec": float64(confirmed) / seconds,
		"p50_ms": ms(500), "p95_ms": ms(950), "p99_ms": ms(990), "p999_ms": ms(999), "max_ms": ms(1000),
	}
	if coldTrace {
		summary["cold_trace"] = true
	}
	if rate > 0 {
		for i, r := range results {
			latency[i] = r.lag + r.elapsed
		}
		slices.Sort(latency)
		summary["scheduled_p99_ms"] = ms(990)
		summary["scheduled_p999_ms"] = ms(999)
		summary["scheduled_max_ms"] = ms(1000)
	}
	err := json.NewEncoder(os.Stdout).Encode(summary)
	if err != nil || errors > 0 {
		os.Exit(1)
	}
}
