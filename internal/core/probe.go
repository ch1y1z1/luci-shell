package core

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"
)

const (
	// DefaultProbeTimeout allows cold Tailscale DERP / WireGuard wakeups (~2.5-4.5s)
	// to complete without penalizing fast LAN/warm endpoints, which still commit
	// immediately or after DefaultGraceWindow (150 ms).
	DefaultProbeTimeout = 6 * time.Second
	DefaultGraceWindow  = 150 * time.Millisecond
	probeBodyReadLimit  = 4096
)

// ErrAllEndpointsFailed is returned when no configured endpoint passed TLS SPKI
// verification and LuCI readiness checks.
var ErrAllEndpointsFailed = errors.New("all endpoints unreachable or failed SPKI verification")

// ProbeStatus represents the state of a single endpoint during concurrent probing.
type ProbeStatus string

const (
	ProbePending      ProbeStatus = "PENDING"
	ProbeReady        ProbeStatus = "READY"
	ProbeSPKIMismatch ProbeStatus = "SPKI_MISMATCH"
	ProbeTimeout      ProbeStatus = "TIMEOUT"
	ProbeUnreachable  ProbeStatus = "UNREACHABLE"
	ProbeNotLuCI      ProbeStatus = "NOT_LUCI"
	ProbeCancelled    ProbeStatus = "CANCELLED"
)

// EndpointProbeResult records the probe outcome for one ordered IPv4 entry.
type EndpointProbeResult struct {
	Index      int
	Endpoint   string
	Host       string
	Status     ProbeStatus
	Latency    time.Duration
	Cert       *CertInfo
	ActualSPKI string
	Detail     string
	Err        error
}

// ProbeSummary captures the winning endpoint and full diagnostic outcomes.
type ProbeSummary struct {
	Selected    *EndpointProbeResult
	Results     []EndpointProbeResult
	Elapsed     time.Duration
	EarlyCommit bool
}

// ProbeOptions lets tests tune probe timeouts and grace window cleanly.
type ProbeOptions struct {
	EndpointTimeout time.Duration
	GraceWindow     time.Duration
	OnUpdate        func([]EndpointProbeResult)
}

// ProbeDevice concurrently probes dev.Endpoints[0..N-1] using SPKI-pinned TLS
// and selects the highest-priority LuCI-ready endpoint using a deterministic
// single-coordinator 150 ms monotonic grace window (Spec §5).
func ProbeDevice(ctx context.Context, dev Device, opts ProbeOptions) (*ProbeSummary, error) {
	if len(dev.Endpoints) == 0 {
		return nil, ErrNoEndpoints
	}
	epTimeout := opts.EndpointTimeout
	if epTimeout <= 0 {
		epTimeout = DefaultProbeTimeout
	}
	grace := opts.GraceWindow
	if grace <= 0 {
		grace = DefaultGraceWindow
	}

	start := time.Now()
	probeCtx, cancelAll := context.WithCancel(ctx)
	defer cancelAll()

	n := len(dev.Endpoints)
	results := make([]EndpointProbeResult, n)
	for i, ep := range dev.Endpoints {
		results[i] = EndpointProbeResult{
			Index:    i,
			Endpoint: ep,
			Host:     EndpointHostPort(ep),
			Status:   ProbePending,
		}
	}
	emit := func() {
		if opts.OnUpdate != nil {
			opts.OnUpdate(slices.Clone(results))
		}
	}
	emit()

	ch := make(chan EndpointProbeResult, n)
	for i, ep := range dev.Endpoints {
		go func(idx int, endpoint string) {
			res := probeSingleEndpoint(probeCtx, idx, endpoint, dev.SPKISHA256, epTimeout)
			ch <- res
		}(i, ep)
	}

	bestIdx := -1
	finished := make([]bool, n)
	completed := 0
	var graceTimer *time.Timer
	var graceCh <-chan time.Time
	earlyCommit := false

	allHigherFinished := func(idx int) bool {
		for j := 0; j < idx; j++ {
			if !finished[j] {
				return false
			}
		}
		return true
	}

	commit := func(early bool) (*ProbeSummary, error) {
		cancelAll()
		if graceTimer != nil {
			graceTimer.Stop()
		}
		for i := range results {
			if !finished[i] {
				results[i].Status = ProbeCancelled
				results[i].Detail = "高优入口已就绪，取消探测"
			}
		}
		emit()
		if bestIdx < 0 {
			return &ProbeSummary{
				Results: results,
				Elapsed: time.Since(start),
			}, ErrAllEndpointsFailed
		}
		winner := results[bestIdx]
		return &ProbeSummary{
			Selected:    &winner,
			Results:     results,
			Elapsed:     time.Since(start),
			EarlyCommit: early,
		}, nil
	}

	for completed < n {
		select {
		case <-ctx.Done():
			cancelAll()
			if graceTimer != nil {
				graceTimer.Stop()
			}
			for i := range results {
				if !finished[i] {
					results[i].Status = ProbeCancelled
				}
			}
			emit()
			return &ProbeSummary{Results: results, Elapsed: time.Since(start)}, ctx.Err()

		case res := <-ch:
			if finished[res.Index] {
				continue
			}
			finished[res.Index] = true
			completed++
			results[res.Index] = res

			if res.Status == ProbeReady {
				if bestIdx == -1 || res.Index < bestIdx {
					bestIdx = res.Index
				}
				// Highest priority (#0) or all higher priorities already failed -> commit immediately.
				if bestIdx == 0 || allHigherFinished(bestIdx) {
					earlyCommit = bestIdx > 0
					return commit(earlyCommit)
				}
				// Start the single 150 ms monotonic grace timer upon first qualified candidate.
				if graceTimer == nil {
					graceTimer = time.NewTimer(grace)
					graceCh = graceTimer.C
				}
			} else if bestIdx >= 0 && allHigherFinished(bestIdx) {
				// All endpoints ranked above our current best have now failed -> commit immediately!
				earlyCommit = true
				return commit(true)
			}
			emit()

		case <-graceCh:
			// Grace window elapsed: commit the highest-priority READY candidate observed so far.
			return commit(false)
		}
	}

	return commit(earlyCommit)
}

func probeSingleEndpoint(parentCtx context.Context, idx int, endpoint, expectedSPKI string, timeout time.Duration) EndpointProbeResult {
	res := EndpointProbeResult{
		Index:    idx,
		Endpoint: endpoint,
		Host:     EndpointHostPort(endpoint),
	}
	t0 := time.Now()
	ctx, cancel := context.WithTimeout(parentCtx, timeout)
	defer cancel()

	var certMu sync.Mutex
	var certInfo *CertInfo
	rt, err := NewPinnedTransport(endpoint, expectedSPKI, func(ci CertInfo) {
		certMu.Lock()
		c := ci
		certInfo = &c
		certMu.Unlock()
	})
	if err != nil {
		res.Status = ProbeUnreachable
		res.Detail = "无效入口地址"
		res.Err = err
		res.Latency = time.Since(t0)
		return res
	}
	defer rt.CloseIdleConnections()

	client := &http.Client{
		Transport: rt,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(endpoint, "/")+"/cgi-bin/luci/", nil)
	if err != nil {
		res.Status = ProbeUnreachable
		res.Err = err
		res.Latency = time.Since(t0)
		return res
	}
	req.Header.Set("User-Agent", "LuCIShell/1.0")

	resp, err := client.Do(req)
	res.Latency = time.Since(t0)
	if err != nil {
		var mismatch *SPKIMismatchError
		switch {
		case errors.As(err, &mismatch):
			res.Status = ProbeSPKIMismatch
			res.ActualSPKI = mismatch.Actual
			res.Detail = "SPKI_MISMATCH · 公钥不匹配，已拦截跳过"
			res.Err = mismatch
		case errors.Is(parentCtx.Err(), context.Canceled):
			res.Status = ProbeCancelled
			res.Detail = "已取消探测"
			res.Err = parentCtx.Err()
		case errors.Is(err, context.DeadlineExceeded) || errors.Is(ctx.Err(), context.DeadlineExceeded):
			res.Status = ProbeTimeout
			res.Detail = "连接超时"
			res.Err = err
		default:
			res.Status = ProbeUnreachable
			res.Detail = "不可达"
			res.Err = err
		}
		return res
	}
	defer resp.Body.Close()

	bodyBytes, _ := io.ReadAll(io.LimitReader(resp.Body, probeBodyReadLimit))
	bodyLower := strings.ToLower(string(bodyBytes))

	certMu.Lock()
	res.Cert = certInfo
	certMu.Unlock()

	if isLuCIReadyResponse(resp, bodyLower) {
		res.Status = ProbeReady
		res.Detail = fmt.Sprintf("SPKI 验真通过 · LuCI 就绪 (%d ms)", max(1, res.Latency.Milliseconds()))
		return res
	}

	res.Status = ProbeNotLuCI
	res.Detail = fmt.Sprintf("非 LuCI 就绪响应 (HTTP %d)", resp.StatusCode)
	res.Err = fmt.Errorf("unexpected HTTP %d from /cgi-bin/luci/", resp.StatusCode)
	return res
}

func isLuCIReadyResponse(resp *http.Response, bodyLower string) bool {
	if resp.StatusCode == http.StatusForbidden &&
		strings.EqualFold(strings.TrimSpace(resp.Header.Get("X-Luci-Login-Required")), "yes") {
		return true
	}
	if resp.StatusCode == http.StatusOK {
		if strings.Contains(bodyLower, "luci") ||
			strings.Contains(bodyLower, "openwrt") ||
			strings.Contains(bodyLower, "sysauth") {
			return true
		}
	}
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		loc := strings.ToLower(resp.Header.Get("Location"))
		if strings.HasPrefix(loc, "/cgi-bin/luci") {
			return true
		}
	}
	return false
}
