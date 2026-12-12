package core

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type mockLuCIServer struct {
	server        *httptest.Server
	spki          string
	password      string
	delay         time.Duration
	loginAttempts atomic.Int32
	writeHits     atomic.Int32

	mu           sync.Mutex
	activeCookie string
	expiredOnce  bool
	expireNext   bool
}

func newMockLuCIServer(t *testing.T, password string, expiredCert bool, delay time.Duration) *mockLuCIServer {
	t.Helper()

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate ecdsa key: %v", err)
	}
	notBefore := time.Now().Add(-24 * time.Hour)
	notAfter := time.Now().Add(365 * 24 * time.Hour)
	if expiredCert {
		notBefore = time.Now().Add(-72 * time.Hour)
		notAfter = time.Now().Add(-24 * time.Hour)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "zte-u30air"},
		NotBefore:    notBefore,
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse cert: %v", err)
	}
	_, spki, err := ComputeSPKISHA256(leaf)
	if err != nil {
		t.Fatalf("compute spki: %v", err)
	}

	m := &mockLuCIServer{
		spki:     spki,
		password: password,
		delay:    delay,
	}

	srv := httptest.NewUnstartedServer(http.HandlerFunc(m.serveHTTP))
	srv.TLS = &tls.Config{
		Certificates: []tls.Certificate{{
			Certificate: [][]byte{der},
			PrivateKey:  priv,
			Leaf:        leaf,
		}},
	}
	srv.StartTLS()
	m.server = srv
	t.Cleanup(srv.Close)
	return m
}

func (m *mockLuCIServer) serveHTTP(w http.ResponseWriter, r *http.Request) {
	if m.delay > 0 {
		select {
		case <-time.After(m.delay):
		case <-r.Context().Done():
			return
		}
	}

	// Login POST /cgi-bin/luci/
	if r.URL.Path == "/cgi-bin/luci/" && r.Method == http.MethodPost {
		m.loginAttempts.Add(1)
		if err := r.ParseForm(); err != nil {
			http.Error(w, "bad form", http.StatusBadRequest)
			return
		}
		user := r.FormValue("luci_username")
		pass := r.FormValue("luci_password")
		if user == "root" && pass == m.password {
			tok := fmt.Sprintf("sid-%d", m.loginAttempts.Load())
			m.mu.Lock()
			m.activeCookie = tok
			m.mu.Unlock()
			http.SetCookie(w, &http.Cookie{
				Name:     "sysauth_https",
				Value:    tok,
				Path:     "/cgi-bin/luci/",
				HttpOnly: true,
				Secure:   true,
			})
			w.Header().Set("Location", "/cgi-bin/luci/admin/status/overview")
			w.WriteHeader(http.StatusFound)
			return
		}
		w.Header().Set("X-Luci-Login-Required", "yes")
		w.WriteHeader(http.StatusForbidden)
		_, _ = io.WriteString(w, "Invalid username and/or password")
		return
	}

	// Check session cookie
	m.mu.Lock()
	active := m.activeCookie
	shouldExpire := m.expireNext
	if shouldExpire {
		m.expireNext = false
		m.expiredOnce = true
		m.activeCookie = ""
	}
	m.mu.Unlock()

	c, err := r.Cookie("sysauth_https")
	authenticated := !shouldExpire && err == nil && active != "" && c.Value == active

	if !authenticated {
		w.Header().Set("X-Luci-Login-Required", "yes")
		w.WriteHeader(http.StatusForbidden)
		_, _ = io.WriteString(w, "LuCI login required")
		return
	}

	switch r.URL.Path {
	case "/cgi-bin/luci/", "/cgi-bin/luci/admin/status/overview":
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "<html><title>OpenWrt LuCI Overview</title><body>OK</body></html>")
	case "/ubus":
		m.writeHits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":[0,{}]}`)
	default:
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "ok")
	}
}

func TestConfigStoreValidationAndPersistence(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "devices.json")
	secrets := NewMemorySecretStore()

	store, err := OpenConfigStore(path, secrets)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}

	// Plain HTTP and hostnames must be rejected.
	if _, err := NormalizeEndpoint("http://192.168.78.1"); err == nil {
		t.Fatalf("expected plain http to be rejected")
	}
	if _, err := NormalizeEndpoint("router.lan"); err == nil {
		t.Fatalf("expected hostname to be rejected in v1")
	}
	ep, err := NormalizeEndpoint("192.168.78.1")
	if err != nil || ep != "https://192.168.78.1:443" {
		t.Fatalf("normalize endpoint = %q, %v", ep, err)
	}

	spki := "9YzaWtik5z352SjD20NjATWM8L/1gGI2pquVAfx/K1I="
	dev, err := store.UpsertDevice(Device{
		Name:       "ZTE U30 Air (64GB)",
		Endpoints:  []string{"192.168.78.1", "100.64.0.10", "10.10.0.10"},
		Username:   "root",
		SPKISHA256: spki,
	}, "secret-pass", true, true)
	if err != nil {
		t.Fatalf("upsert device: %v", err)
	}

	// Duplicate SPKI on a second device must be rejected (Spec §4.2).
	if _, err := store.UpsertDevice(Device{
		Name:       "Clone Device",
		Endpoints:  []string{"192.168.8.1"},
		Username:   "root",
		SPKISHA256: spki,
	}, "x", true, false); !errors.Is(err, ErrDuplicateSPKI) {
		t.Fatalf("expected ErrDuplicateSPKI, got %v", err)
	}

	// Reload from disk and verify startup resolution.
	store2, err := OpenConfigStore(path, secrets)
	if err != nil {
		t.Fatalf("reopen store: %v", err)
	}
	startup, ok := store2.ResolveStartupDevice()
	if !ok || startup.ID != dev.ID {
		t.Fatalf("expected default startup device %q, got %+v (%v)", dev.ID, startup, ok)
	}
	gotPass, err := store2.GetPassword(startup)
	if err != nil || gotPass != "secret-pass" {
		t.Fatalf("expected stored password, got %q, %v", gotPass, err)
	}
}

func TestProbePhishingInterceptAndPrioritySelection(t *testing.T) {
	// #1: phishing gateway with DIFFERENT key (fast response)
	phish := newMockLuCIServer(t, "wrong", false, 0)
	// #2: real router (slower by 25ms)
	real1 := newMockLuCIServer(t, "correct", false, 25*time.Millisecond)
	// #3: backup real router (even slower)
	real2 := newMockLuCIServer(t, "correct", false, 80*time.Millisecond)

	dev := Device{
		ID:         "u30-air",
		Name:       "ZTE U30 Air",
		Endpoints:  []string{phish.server.URL, real1.server.URL, real2.server.URL},
		Username:   "root",
		SPKISHA256: real1.spki,
	}

	summary, err := ProbeDevice(context.Background(), dev, ProbeOptions{
		EndpointTimeout: 2 * time.Second,
		GraceWindow:     150 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("probe failed: %v", err)
	}
	if summary.Selected == nil || summary.Selected.Index != 1 {
		t.Fatalf("expected endpoint #1 (real1) to win, got %+v", summary.Selected)
	}
	if summary.Results[0].Status != ProbeSPKIMismatch {
		t.Fatalf("expected #0 status SPKI_MISMATCH, got %s", summary.Results[0].Status)
	}
	if !summary.EarlyCommit {
		t.Fatalf("expected early commit once #0 failed and #1 succeeded")
	}
	if phish.loginAttempts.Load() != 0 {
		t.Fatalf("phishing gateway must receive 0 login attempts, got %d", phish.loginAttempts.Load())
	}
}

func TestProbeGraceWindowPrefersHigherPriorityWithin150ms(t *testing.T) {
	// #1 (real primary) responds in 60ms, #2 (backup) responds in 5ms -> #1 MUST still win inside 150ms grace window!
	primary := newMockLuCIServer(t, "correct", false, 60*time.Millisecond)
	backup := newMockLuCIServer(t, "correct", false, 5*time.Millisecond)

	// Share same key/cert? Let's clone primary's TLS cert onto backup so both pass SPKI pinning.
	backup.server.Close()
	backupSrv := httptest.NewUnstartedServer(http.HandlerFunc(backup.serveHTTP))
	backupSrv.TLS = primary.server.TLS
	backupSrv.StartTLS()
	t.Cleanup(backupSrv.Close)

	dev := Device{
		ID:         "u30-air",
		Name:       "ZTE U30 Air",
		Endpoints:  []string{primary.server.URL, backupSrv.URL},
		Username:   "root",
		SPKISHA256: primary.spki,
	}

	summary, err := ProbeDevice(context.Background(), dev, ProbeOptions{
		EndpointTimeout: 2 * time.Second,
		GraceWindow:     150 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("probe failed: %v", err)
	}
	if summary.Selected == nil || summary.Selected.Index != 0 {
		t.Fatalf("expected primary (#0) to beat faster backup (#1) inside grace window, got %+v", summary.Selected)
	}
}

func TestWrongPasswordFailFastSingleAttempt(t *testing.T) {
	router := newMockLuCIServer(t, "real-password", false, 0)
	dev := Device{
		ID:         "u30-air",
		Name:       "ZTE U30 Air",
		Endpoints:  []string{router.server.URL},
		Username:   "root",
		SPKISHA256: router.spki,
	}

	_, err := StartSessionProxy(context.Background(), 1, dev, router.server.URL, "wrong-password", SessionCallbacks{})
	var af *AuthFailedError
	if !errors.As(err, &af) {
		t.Fatalf("expected AuthFailedError, got %v", err)
	}
	if got := router.loginAttempts.Load(); got != 1 {
		t.Fatalf("expected exactly 1 login POST on wrong password, got %d", got)
	}
}

func TestSessionProxyBoundariesExpiryAndNoWriteReplay(t *testing.T) {
	router := newMockLuCIServer(t, "s3cr3t", true, 0) // expired cert to also verify soft warning!
	dev := Device{
		ID:         "u30-air",
		Name:       "ZTE U30 Air",
		Endpoints:  []string{router.server.URL},
		Username:   "root",
		SPKISHA256: router.spki,
	}

	var certWarned atomic.Bool
	var writeNotReplayed atomic.Bool

	proxy, err := StartSessionProxy(context.Background(), 1, dev, router.server.URL, "s3cr3t", SessionCallbacks{
		OnCertWarning: func(info CertInfo) {
			if info.Expired {
				certWarned.Store(true)
			}
		},
		OnWriteNotReplayed: func(path string) {
			writeNotReplayed.Store(true)
		},
	})
	if err != nil {
		t.Fatalf("start session proxy: %v", err)
	}
	defer proxy.Close()

	if !certWarned.Load() {
		t.Fatalf("expected soft expired-cert warning callback to fire while still allowing entry")
	}

	client := &http.Client{
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}

	// 1. Missing local cookie -> 403
	resp, err := client.Get(proxy.EntryURL())
	if err != nil {
		t.Fatalf("get without cookie: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 without local cookie, got %d", resp.StatusCode)
	}

	// 2. One-time /__bootstrap exchange -> 303 + HttpOnly SameSite=Strict cookie; replay fails with 403.
	bootURL := proxy.BootstrapURL()
	resp, err = client.Get(bootURL)
	if err != nil {
		t.Fatalf("bootstrap get: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("expected 303 from bootstrap, got %d", resp.StatusCode)
	}
	var sessionCookie *http.Cookie
	for _, c := range resp.Cookies() {
		if c.Name == LocalSessionCookieName {
			sessionCookie = c
		}
	}
	if sessionCookie == nil || !sessionCookie.HttpOnly || sessionCookie.SameSite != http.SameSiteStrictMode {
		t.Fatalf("unexpected local session cookie: %+v", sessionCookie)
	}
	// Replay of bootstrap nonce must be rejected!
	resp, err = client.Get(bootURL)
	if err != nil {
		t.Fatalf("bootstrap replay: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 on bootstrap nonce reuse, got %d", resp.StatusCode)
	}

	// 3. Authenticated GET works and NEVER leaks upstream sysauth* cookie to WebView.
	req, _ := http.NewRequest(http.MethodGet, proxy.LocalOrigin()+"/cgi-bin/luci/admin/status/overview", nil)
	req.AddCookie(sessionCookie)
	resp, err = client.Do(req)
	if err != nil {
		t.Fatalf("authenticated overview get: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), "OpenWrt LuCI Overview") {
		t.Fatalf("unexpected overview response: %d %q", resp.StatusCode, string(body))
	}
	for _, c := range resp.Cookies() {
		if strings.HasPrefix(strings.ToLower(c.Name), "sysauth") {
			t.Fatalf("upstream sysauth cookie must never leak to browser: %+v", c)
		}
	}

	// 4. Cross-origin POST -> rejected with 403.
	postReq, _ := http.NewRequest(http.MethodPost, proxy.LocalOrigin()+"/ubus", strings.NewReader(`{}`))
	postReq.AddCookie(sessionCookie)
	postReq.Header.Set("Origin", "https://evil.example")
	resp, err = client.Do(postReq)
	if err != nil {
		t.Fatalf("cross-origin post: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 on cross-origin POST, got %d", resp.StatusCode)
	}

	// 5. Expire upstream session -> read-only GET auto re-logins and replays transparently!
	router.mu.Lock()
	router.expireNext = true
	router.mu.Unlock()

	req, _ = http.NewRequest(http.MethodGet, proxy.LocalOrigin()+"/cgi-bin/luci/admin/status/overview", nil)
	req.AddCookie(sessionCookie)
	resp, err = client.Do(req)
	if err != nil {
		t.Fatalf("expired get: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected transparent GET recovery to 200, got %d", resp.StatusCode)
	}

	// 6. Expire upstream session -> write POST recovers session but MUST NOT auto-replay write!
	router.mu.Lock()
	router.expireNext = true
	router.mu.Unlock()

	postReq, _ = http.NewRequest(http.MethodPost, proxy.LocalOrigin()+"/ubus", strings.NewReader(`{"method":"call"}`))
	postReq.AddCookie(sessionCookie)
	postReq.Header.Set("Origin", proxy.LocalOrigin())
	resp, err = client.Do(postReq)
	if err != nil {
		t.Fatalf("expired post: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("expected 409 non-replay on expired POST, got %d", resp.StatusCode)
	}
	if !writeNotReplayed.Load() {
		t.Fatalf("expected OnWriteNotReplayed callback to fire")
	}
	if router.writeHits.Load() != 0 {
		t.Fatalf("expired write POST must NOT have been replayed to upstream, hits=%d", router.writeHits.Load())
	}

	// 7. WebView URL classification blocks foreign loopback ports (e.g. ttyd :7681) & allows external https.
	if got := ClassifyWebViewURL(proxy.EntryURL(), proxy.Port()); got != NavAllowInWebView {
		t.Fatalf("current loopback origin should be allowed, got %v", got)
	}
	if got := ClassifyWebViewURL("http://127.0.0.1:7681/", proxy.Port()); got != NavBlock {
		t.Fatalf("foreign loopback port must be blocked, got %v", got)
	}
	if got := ClassifyWebViewURL("http://localhost:8080/", proxy.Port()); got != NavBlock {
		t.Fatalf("localhost other port must be blocked, got %v", got)
	}
	if got := ClassifyWebViewURL("https://login.tailscale.com/a/1234", proxy.Port()); got != NavOpenExternal {
		t.Fatalf("external https link should open in system browser, got %v", got)
	}
}

func TestSessionProxyUpstreamHotSwap(t *testing.T) {
	// Two endpoints of the SAME physical router (identical TLS key/SPKI & shared LuCI session).
	ep1 := newMockLuCIServer(t, "s3cr3t", false, 0)
	ep2Srv := httptest.NewUnstartedServer(http.HandlerFunc(ep1.serveHTTP))
	ep2Srv.TLS = ep1.server.TLS
	ep2Srv.StartTLS()
	t.Cleanup(ep2Srv.Close)

	dev := Device{
		ID:         "u30-air",
		Name:       "ZTE U30 Air",
		Endpoints:  []string{ep1.server.URL, ep2Srv.URL},
		Username:   "root",
		SPKISHA256: ep1.spki,
	}

	errCh := make(chan string, 4)
	proxy, err := StartSessionProxy(context.Background(), 1, dev, ep1.server.URL, "s3cr3t", SessionCallbacks{
		OnUpstreamError: func(ep string, err error) {
			select {
			case errCh <- ep:
			default:
			}
		},
	})
	if err != nil {
		t.Fatalf("start session proxy: %v", err)
	}
	defer proxy.Close()

	client := &http.Client{
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	localCookie := &http.Cookie{Name: LocalSessionCookieName, Value: proxy.SessionCookieValue()}

	// 1. Verify initial request succeeds via ep1.
	req, _ := http.NewRequest(http.MethodGet, proxy.LocalOrigin()+"/cgi-bin/luci/admin/status/overview", nil)
	req.AddCookie(localCookie)
	resp, err := client.Do(req)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("initial request via ep1 failed: resp=%v err=%v", resp, err)
	}
	resp.Body.Close()

	// 2. Simulate network loss on ep1 -> proxy returns 502 and fires OnUpstreamError.
	ep1.server.Close()
	req, _ = http.NewRequest(http.MethodGet, proxy.LocalOrigin()+"/cgi-bin/luci/admin/status/overview", nil)
	req.AddCookie(localCookie)
	resp, err = client.Do(req)
	if err != nil {
		t.Fatalf("request after ep1 down failed locally: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("expected 502 after ep1 closed, got %d", resp.StatusCode)
	}
	select {
	case failedEP := <-errCh:
		if failedEP != ep1.server.URL {
			t.Fatalf("expected OnUpstreamError for %s, got %s", ep1.server.URL, failedEP)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("expected OnUpstreamError callback after upstream failure")
	}

	// 3. Hot-swap upstream in place to ep2 WITHOUT recreating proxy or changing local port/cookie.
	origPort := proxy.Port()
	changed, err := proxy.SwitchUpstream(ep2Srv.URL)
	if err != nil || !changed {
		t.Fatalf("SwitchUpstream(ep2) = changed:%v err:%v", changed, err)
	}
	if proxy.Port() != origPort {
		t.Fatalf("local port must stay unchanged during hot-swap: got %d want %d", proxy.Port(), origPort)
	}
	if ep1.loginAttempts.Load() != 1 {
		t.Fatalf("expected session cookie migration without extra login POST, loginAttempts=%d", ep1.loginAttempts.Load())
	}

	// 4. Same local cookie + same loopback URL now seamlessly hits ep2 with ZERO re-login!
	req, _ = http.NewRequest(http.MethodGet, proxy.LocalOrigin()+"/cgi-bin/luci/admin/status/overview", nil)
	req.AddCookie(localCookie)
	resp, err = client.Do(req)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("request after hot-swap to ep2 failed: resp=%v err=%v", resp, err)
	}
	resp.Body.Close()
	if ep1.loginAttempts.Load() != 1 {
		t.Fatalf("expected migrated sysauth cookie to work on ep2 without re-login, got %d logins", ep1.loginAttempts.Load())
	}

	// 5. Switching to same endpoint returns changed=false.
	changed, err = proxy.SwitchUpstream(ep2Srv.URL)
	if err != nil || changed {
		t.Fatalf("SwitchUpstream(same) = changed:%v err:%v, want false, nil", changed, err)
	}
}

func TestLiveProbeFromEnv(t *testing.T) {
	rawEPs := strings.TrimSpace(os.Getenv("LUCI_LIVE_ENDPOINTS"))
	spki := strings.TrimSpace(os.Getenv("LUCI_LIVE_SPKI"))
	if rawEPs == "" || spki == "" {
		t.Skip("set LUCI_LIVE_ENDPOINTS and LUCI_LIVE_SPKI for live read-only hardware probe")
	}
	var eps []string
	for _, part := range strings.Split(rawEPs, ",") {
		norm, err := NormalizeEndpoint(part)
		if err != nil {
			t.Fatalf("invalid endpoint %q: %v", part, err)
		}
		eps = append(eps, norm)
	}
	dev := Device{
		ID:         "live-test",
		Name:       "Live Router",
		Endpoints:  eps,
		Username:   "root",
		SPKISHA256: spki,
	}
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	sum, err := ProbeDevice(ctx, dev, ProbeOptions{})
	if err != nil {
		for _, r := range sum.Results {
			t.Logf("#%d %-15s -> %-13s (%dms) %s", r.Index+1, r.Host, r.Status, r.Latency.Milliseconds(), r.Detail)
		}
		t.Fatalf("live probe failed: %v", err)
	}
	for _, r := range sum.Results {
		t.Logf("#%d %-15s -> %-13s (%dms) %s", r.Index+1, r.Host, r.Status, r.Latency.Milliseconds(), r.Detail)
	}
	if sum.Selected == nil {
		t.Fatalf("expected a selected endpoint")
	}
	t.Logf("SELECTED #%d %s in %v (earlyCommit=%v)", sum.Selected.Index+1, sum.Selected.Endpoint, sum.Elapsed.Round(time.Millisecond), sum.EarlyCommit)
}
