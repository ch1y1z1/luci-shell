package core

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	LocalSessionCookieName = "luci_shell_session"
	BootstrapPath          = "/__bootstrap"
	BootstrapTTL           = 5 * time.Second
)

// NavAction describes how the WebView should handle a requested URL navigation.
type NavAction int

const (
	NavAllowInWebView NavAction = iota
	NavOpenExternal
	NavBlock
)

// ClassifyWebViewURL enforces Spec §3.2.2:
//   - Current loopback origin (http://127.0.0.1:<localPort>) -> allow in WebView
//   - Any OTHER loopback host/port (127.0.0.1 / localhost / [::1]) -> BLOCK
//     (blocks cross-port cookie leaks and ttyd :7681 mistakes)
//   - External https:// URLs -> open in system browser (e.g. Tailscale login)
//   - Everything else -> block
func ClassifyWebViewURL(rawURL string, localPort int) NavAction {
	if rawURL == "" || rawURL == "about:blank" {
		return NavAllowInWebView
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return NavBlock
	}
	scheme := strings.ToLower(u.Scheme)
	host := strings.ToLower(u.Hostname())
	port := u.Port()
	localPortStr := strconv.Itoa(localPort)

	if isLoopbackHost(host) {
		if scheme == "http" && host == "127.0.0.1" && port == localPortStr {
			return NavAllowInWebView
		}
		return NavBlock
	}
	if scheme == "https" {
		return NavOpenExternal
	}
	return NavBlock
}

func isLoopbackHost(host string) bool {
	if host == "localhost" || strings.HasSuffix(host, ".localhost") || host == "::1" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// SessionCallbacks receives asynchronous lifecycle notifications from SessionProxy.
type SessionCallbacks struct {
	OnAuthFailed       func(err *AuthFailedError)
	OnWriteNotReplayed func(path string)
	OnCertWarning      func(info CertInfo)
	OnUpstreamError    func(endpoint string, err error)
}

type upstreamTarget struct {
	url  *url.URL
	rt   *PinnedRoundTripper
	auth *Authenticator
}

// SessionProxy binds 127.0.0.1:0 and reverse-proxies a single active, SPKI-verified
// OpenWrt LuCI upstream with strict local origin & cookie boundaries (Spec §3.2).
// Its upstream endpoint can be hot-swapped in place via SwitchUpstream when the
// client changes networks (e.g. LAN <-> Tailscale <-> EasyTier) without breaking
// the WebView or changing the local loopback port.
type SessionProxy struct {
	gen      uint64
	device   Device
	password string
	cb       SessionCallbacks

	switchMu sync.Mutex
	target   atomic.Pointer[upstreamTarget]
	certOnce sync.Once

	listener net.Listener
	server   *http.Server
	port     int
	localKey string

	ctx    context.Context
	cancel context.CancelFunc

	bootMu       sync.Mutex
	bootNonce    string
	bootDeadline time.Time
	bootConsumed bool

	authFailedOnce sync.Once
	closed         atomic.Bool
}

// StartSessionProxy performs the initial verified login and starts a restricted
// loopback proxy on 127.0.0.1:0 for one active device session.
func StartSessionProxy(
	parentCtx context.Context,
	gen uint64,
	dev Device,
	endpoint string,
	password string,
	cb SessionCallbacks,
) (*SessionProxy, error) {
	ctx, cancel := context.WithCancel(context.Background())
	sp := &SessionProxy{
		gen:          gen,
		device:       dev,
		password:     password,
		cb:           cb,
		localKey:     randomHex(32),
		bootNonce:    randomHex(32),
		bootDeadline: time.Now().Add(BootstrapTTL),
		ctx:          ctx,
		cancel:       cancel,
	}

	tgt, err := sp.buildTarget(endpoint, nil)
	if err != nil {
		cancel()
		return nil, err
	}

	// Execute initial single-attempt login BEFORE exposing the loopback proxy.
	if err := tgt.auth.EnsureLogin(parentCtx, ""); err != nil {
		tgt.rt.CloseIdleConnections()
		cancel()
		return nil, err
	}
	sp.target.Store(tgt)

	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		tgt.rt.CloseIdleConnections()
		cancel()
		return nil, fmt.Errorf("bind loopback proxy: %w", err)
	}
	sp.listener = ln
	sp.port = ln.Addr().(*net.TCPAddr).Port

	sp.server = &http.Server{
		Handler:           sp,
		ReadHeaderTimeout: 10 * time.Second,
	}

	go func() {
		_ = sp.server.Serve(ln)
	}()

	return sp, nil
}

func (p *SessionProxy) buildTarget(endpoint string, seedCookies []*http.Cookie) (*upstreamTarget, error) {
	normEP, err := NormalizeEndpoint(endpoint)
	if err != nil {
		return nil, err
	}
	upURL, err := url.Parse(normEP)
	if err != nil {
		return nil, err
	}

	rt, err := NewPinnedTransport(normEP, p.device.SPKISHA256, func(ci CertInfo) {
		if ci.Expired && p.cb.OnCertWarning != nil {
			p.certOnce.Do(func() { p.cb.OnCertWarning(ci) })
		}
	})
	if err != nil {
		return nil, err
	}

	auth, err := NewAuthenticator(p.device, normEP, p.password, rt)
	if err != nil {
		rt.CloseIdleConnections()
		return nil, err
	}
	if len(seedCookies) > 0 {
		auth.ImportAuthCookies(seedCookies)
	}

	return &upstreamTarget{
		url:  upURL,
		rt:   rt,
		auth: auth,
	}, nil
}

func (p *SessionProxy) Generation() uint64   { return p.gen }
func (p *SessionProxy) Device() Device       { return p.device }
func (p *SessionProxy) UpstreamURL() string {
	if tgt := p.target.Load(); tgt != nil {
		return tgt.url.String()
	}
	return ""
}
func (p *SessionProxy) UpstreamHost() string { return EndpointHostPort(p.UpstreamURL()) }

// SwitchUpstream hot-swaps the SPKI-pinned upstream target to newEndpoint in place
// while preserving the local loopback listener, local session cookie, and migrated
// upstream sysauth cookie. When newEndpoint matches the active endpoint, stale
// idle sockets are still flushed so resumed connections recover cleanly.
func (p *SessionProxy) SwitchUpstream(newEndpoint string) (bool, error) {
	if p.closed.Load() {
		return false, errors.New("session closed")
	}
	normEP, err := NormalizeEndpoint(newEndpoint)
	if err != nil {
		return false, err
	}

	p.switchMu.Lock()
	defer p.switchMu.Unlock()

	if p.closed.Load() {
		return false, errors.New("session closed")
	}
	old := p.target.Load()
	if old != nil && strings.EqualFold(old.url.String(), normEP) {
		old.rt.CloseIdleConnections()
		return false, nil
	}

	var seed []*http.Cookie
	if old != nil {
		seed = old.auth.ExportAuthCookies()
	}
	next, err := p.buildTarget(normEP, seed)
	if err != nil {
		return false, err
	}
	p.target.Store(next)
	if old != nil {
		old.rt.CloseIdleConnections()
	}
	return true, nil
}

// FlushIdleConnections drops cached keep-alive TCP sockets on the active upstream
// transport (useful after mobile/laptop sleep or network switches).
func (p *SessionProxy) FlushIdleConnections() {
	if tgt := p.target.Load(); tgt != nil {
		tgt.rt.CloseIdleConnections()
	}
}
func (p *SessionProxy) Port() int            { return p.port }
func (p *SessionProxy) LocalOrigin() string  { return fmt.Sprintf("http://127.0.0.1:%d", p.port) }
func (p *SessionProxy) LocalHost() string    { return fmt.Sprintf("127.0.0.1:%d", p.port) }
func (p *SessionProxy) SessionCookieValue() string {
	return p.localKey
}

// EntryURL returns the clean LuCI root URL (used when cookie was pre-injected via mygo.Cookies.Set).
func (p *SessionProxy) EntryURL() string {
	return p.LocalOrigin() + "/cgi-bin/luci/"
}

// BootstrapURL returns the 5-second one-time bootstrap URL (used on Android or when
// native cookie pre-injection is unsupported).
func (p *SessionProxy) BootstrapURL() string {
	p.bootMu.Lock()
	defer p.bootMu.Unlock()
	p.bootDeadline = time.Now().Add(BootstrapTTL)
	return fmt.Sprintf("%s%s?n=%s", p.LocalOrigin(), BootstrapPath, url.QueryEscape(p.bootNonce))
}

// Close immediately revokes the loopback proxy, cancels in-flight upstream
// requests, closes the listener, and drops upstream idle sockets.
func (p *SessionProxy) Close() error {
	if !p.closed.CompareAndSwap(false, true) {
		return nil
	}
	p.cancel()
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	err := p.server.Shutdown(shutdownCtx)
	_ = p.listener.Close()
	if tgt := p.target.Load(); tgt != nil {
		tgt.rt.CloseIdleConnections()
	}
	return err
}

func (p *SessionProxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if p.closed.Load() {
		http.Error(w, "session closed", http.StatusServiceUnavailable)
		return
	}

	// 1. Strict Host authority check (prevents DNS rebinding / foreign Host headers).
	if r.Host != p.LocalHost() {
		http.Error(w, "forbidden host", http.StatusForbidden)
		return
	}

	// 2. Reject WebSocket / Upgrade in v1 (ttyd is explicitly out of scope).
	if strings.TrimSpace(r.Header.Get("Upgrade")) != "" {
		http.Error(w, "upgrade not supported", http.StatusForbidden)
		return
	}

	// 3. One-time /__bootstrap cookie exchange route.
	if r.URL.Path == BootstrapPath {
		p.handleBootstrap(w, r)
		return
	}

	// 4. Strict local HttpOnly SameSite=Strict cookie verification.
	c, err := r.Cookie(LocalSessionCookieName)
	if err != nil || subtle.ConstantTimeCompare([]byte(c.Value), []byte(p.localKey)) != 1 {
		http.Error(w, "unauthorized local session", http.StatusForbidden)
		return
	}

	// 5. Write operations require exact local Origin (zero CORS).
	isReadOnly := r.Method == http.MethodGet || r.Method == http.MethodHead
	if !isReadOnly {
		origin := strings.TrimSpace(r.Header.Get("Origin"))
		if origin != p.LocalOrigin() {
			http.Error(w, "forbidden origin", http.StatusForbidden)
			return
		}
	}

	p.proxyRequest(w, r, isReadOnly)
}

func (p *SessionProxy) handleBootstrap(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	token := r.URL.Query().Get("n")

	p.bootMu.Lock()
	valid := !p.bootConsumed &&
		time.Now().Before(p.bootDeadline) &&
		subtle.ConstantTimeCompare([]byte(token), []byte(p.bootNonce)) == 1
	if valid {
		p.bootConsumed = true
	}
	p.bootMu.Unlock()

	if !valid {
		http.Error(w, "invalid or expired bootstrap token", http.StatusForbidden)
		return
	}

	http.SetCookie(w, &http.Cookie{
		Name:     LocalSessionCookieName,
		Value:    p.localKey,
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
	})
	http.Redirect(w, r, "/cgi-bin/luci/", http.StatusSeeOther)
}

func (p *SessionProxy) proxyRequest(w http.ResponseWriter, r *http.Request, isReadOnly bool) {
	reqCtx, cancel := context.WithCancel(r.Context())
	defer cancel()
	go func() {
		select {
		case <-p.ctx.Done():
			cancel()
		case <-reqCtx.Done():
		}
	}()

	tgt := p.target.Load()
	if tgt == nil {
		http.Error(w, "session unavailable", http.StatusServiceUnavailable)
		return
	}

	prevToken := tgt.auth.CurrentAuthCookie()
	resp, err := p.forwardOnce(reqCtx, tgt, r, r.Body)
	if err != nil {
		if p.closed.Load() {
			http.Error(w, "session closed", http.StatusServiceUnavailable)
			return
		}
		// Notify controller to silently re-probe & hot-swap upstream if the network changed.
		if p.cb.OnUpstreamError != nil && !errors.Is(r.Context().Err(), context.Canceled) {
			ep := tgt.url.String()
			go p.cb.OnUpstreamError(ep, err)
		}
		http.Error(w, "upstream error: "+err.Error(), http.StatusBadGateway)
		return
	}

	// Detect LuCI session expiry (HTTP 403 + x-luci-login-required: yes).
	if resp.StatusCode == http.StatusForbidden &&
		strings.EqualFold(strings.TrimSpace(resp.Header.Get("X-Luci-Login-Required")), "yes") {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()

		loginErr := tgt.auth.EnsureLogin(reqCtx, prevToken)
		if loginErr != nil {
			var af *AuthFailedError
			if !errors.As(loginErr, &af) {
				af = &AuthFailedError{
					DeviceID:   p.device.ID,
					DeviceName: p.device.Name,
					Endpoint:   tgt.url.String(),
					Reason:     loginErr.Error(),
					Err:        loginErr,
				}
			}
			p.authFailedOnce.Do(func() {
				if p.cb.OnAuthFailed != nil {
					p.cb.OnAuthFailed(af)
				}
			})
			http.Error(w, af.Error(), http.StatusUnauthorized)
			return
		}

		// Spec §6.2: replay only read-only GET/HEAD; NEVER replay write requests.
		if !isReadOnly {
			if p.cb.OnWriteNotReplayed != nil {
				p.cb.OnWriteNotReplayed(r.URL.Path)
			}
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			w.WriteHeader(http.StatusConflict)
			_, _ = io.WriteString(w, "会话已恢复，为防止重复提交，未自动重放刚才的写操作，请确认后重新提交。")
			return
		}

		resp, err = p.forwardOnce(reqCtx, tgt, r, nil)
		if err != nil {
			if p.cb.OnUpstreamError != nil && !errors.Is(r.Context().Err(), context.Canceled) {
				ep := tgt.url.String()
				go p.cb.OnUpstreamError(ep, err)
			}
			http.Error(w, "upstream replay error: "+err.Error(), http.StatusBadGateway)
			return
		}
	}
	defer resp.Body.Close()

	// Absorb any upstream Set-Cookie into Go CookieJar and strip sysauth* from browser response.
	p.absorbAndCopyHeaders(w, tgt, resp)
	w.WriteHeader(resp.StatusCode)
	_, _ = io.Copy(w, resp.Body)
}

func (p *SessionProxy) forwardOnce(ctx context.Context, tgt *upstreamTarget, r *http.Request, body io.Reader) (*http.Response, error) {
	target := &url.URL{
		Scheme:   tgt.url.Scheme,
		Host:     tgt.url.Host,
		Path:     r.URL.Path,
		RawPath:  r.URL.RawPath,
		RawQuery: r.URL.RawQuery,
	}

	outReq, err := http.NewRequestWithContext(ctx, r.Method, target.String(), body)
	if err != nil {
		return nil, err
	}
	if body != nil && r.ContentLength >= 0 {
		outReq.ContentLength = r.ContentLength
	}

	copyRequestHeaders(outReq.Header, r.Header)
	outReq.Host = tgt.url.Host
	outReq.Header.Set("Host", tgt.url.Host)

	// Rewrite Origin and Referer from verified local origin to verified upstream origin.
	upOrigin := tgt.url.Scheme + "://" + tgt.url.Host
	if orig := strings.TrimSpace(r.Header.Get("Origin")); orig == p.LocalOrigin() {
		outReq.Header.Set("Origin", upOrigin)
	} else {
		outReq.Header.Del("Origin")
	}
	if ref := strings.TrimSpace(r.Header.Get("Referer")); ref != "" {
		if ru, err := url.Parse(ref); err == nil &&
			strings.EqualFold(ru.Scheme, "http") && ru.Host == p.LocalHost() {
			ru.Scheme = tgt.url.Scheme
			ru.Host = tgt.url.Host
			outReq.Header.Set("Referer", ru.String())
		} else {
			outReq.Header.Del("Referer")
		}
	}

	// Strip all browser cookies and attach upstream cookies strictly from Go CookieJar.
	outReq.Header.Del("Cookie")
	if jar := tgt.auth.Jar(); jar != nil {
		for _, c := range jar.Cookies(target) {
			outReq.AddCookie(c)
		}
	}

	resp, err := tgt.rt.RoundTrip(outReq)
	if err != nil {
		return nil, err
	}
	if jar := tgt.auth.Jar(); jar != nil {
		if cookies := resp.Cookies(); len(cookies) > 0 {
			jar.SetCookies(target, cookies)
		}
	}
	return resp, nil
}

func (p *SessionProxy) absorbAndCopyHeaders(w http.ResponseWriter, tgt *upstreamTarget, resp *http.Response) {
	dst := w.Header()
	for k, vals := range resp.Header {
		if isHopByHopHeader(k) ||
			strings.EqualFold(k, "Set-Cookie") ||
			strings.EqualFold(k, "Access-Control-Allow-Origin") ||
			strings.EqualFold(k, "Access-Control-Allow-Credentials") ||
			strings.EqualFold(k, "Access-Control-Allow-Headers") ||
			strings.EqualFold(k, "Access-Control-Allow-Methods") {
			continue
		}
		if strings.EqualFold(k, "Location") && len(vals) > 0 {
			rewritten := p.rewriteLocation(tgt, vals[0])
			if rewritten != "" {
				dst.Set("Location", rewritten)
			}
			continue
		}
		for _, v := range vals {
			dst.Add(k, v)
		}
	}

	// Forward non-auth cookies only if any benign UI cookie exists (sysauth* never leaves Go).
	for _, c := range resp.Cookies() {
		if isUpstreamAuthCookie(c.Name) {
			continue
		}
		cCopy := *c
		cCopy.Secure = false
		cCopy.Domain = ""
		dst.Add("Set-Cookie", cCopy.String())
	}

	// Prevent clickjacking and block cross-port localhost framing while preserving external https:// subresources.
	if dst.Get("Content-Security-Policy") == "" {
		dst.Set("Content-Security-Policy", "frame-ancestors 'self'")
	}
}

func (p *SessionProxy) rewriteLocation(tgt *upstreamTarget, loc string) string {
	loc = strings.TrimSpace(loc)
	if loc == "" {
		return ""
	}
	// Relative URL stays relative to local origin.
	if strings.HasPrefix(loc, "/") && !strings.HasPrefix(loc, "//") {
		return loc
	}
	u, err := url.Parse(loc)
	if err != nil {
		return ""
	}
	if u.Scheme == "" && strings.HasPrefix(loc, "//") {
		u.Scheme = tgt.url.Scheme
	}
	// Same-origin upstream redirect -> rewrite back to local loopback origin.
	if strings.EqualFold(u.Scheme, tgt.url.Scheme) && strings.EqualFold(u.Host, tgt.url.Host) {
		u.Scheme = "http"
		u.Host = p.LocalHost()
		return u.String()
	}
	// Also handle uhttpd redirect omitting default :443.
	if strings.EqualFold(u.Scheme, "https") && u.Port() == "" && strings.EqualFold(u.Hostname(), tgt.url.Hostname()) && tgt.url.Port() == "443" {
		u.Scheme = "http"
		u.Host = p.LocalHost()
		return u.String()
	}
	// Allow clean external https:// redirects (e.g., Tailscale auth), block foreign loopback / http.
	if strings.EqualFold(u.Scheme, "https") && !isLoopbackHost(strings.ToLower(u.Hostname())) {
		return u.String()
	}
	return ""
}

func copyRequestHeaders(dst, src http.Header) {
	for k, vals := range src {
		if isHopByHopHeader(k) ||
			strings.EqualFold(k, "Cookie") ||
			strings.EqualFold(k, "Host") ||
			strings.EqualFold(k, "Idempotency-Key") ||
			strings.EqualFold(k, "X-Idempotency-Key") ||
			strings.EqualFold(k, "X-Forwarded-For") ||
			strings.EqualFold(k, "X-Forwarded-Host") ||
			strings.EqualFold(k, "X-Forwarded-Proto") {
			continue
		}
		for _, v := range vals {
			dst.Add(k, v)
		}
	}
}

func isHopByHopHeader(k string) bool {
	switch strings.ToLower(k) {
	case "connection", "keep-alive", "proxy-authenticate", "proxy-authorization",
		"te", "trailer", "transfer-encoding", "upgrade":
		return true
	default:
		return false
	}
}

func randomHex(nBytes int) string {
	b := make([]byte, nBytes)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}
