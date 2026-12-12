package core

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"strings"
	"sync"
	"time"
)

const DefaultLoginTimeout = 8 * time.Second

// AuthFailedError is returned when the single serialized auto-login attempt fails.
// Per Spec §6.2, callers must stop retrying immediately and return to Layer 1 UI.
type AuthFailedError struct {
	DeviceID   string
	DeviceName string
	Endpoint   string
	StatusCode int
	Reason     string
	Err        error
}

func (e *AuthFailedError) Error() string {
	if e.Reason != "" {
		return fmt.Sprintf("登录 %s 失败：%s", e.DeviceName, e.Reason)
	}
	if e.Err != nil {
		return fmt.Sprintf("登录 %s 失败：%v", e.DeviceName, e.Err)
	}
	return fmt.Sprintf("登录 %s 失败", e.DeviceName)
}

func (e *AuthFailedError) Unwrap() error { return e.Err }

// Authenticator performs serialized, fail-fast single-attempt LuCI authentication
// over the pinned TLS transport and owns the upstream Go CookieJar.
type Authenticator struct {
	mu       sync.Mutex
	device   Device
	endpoint *url.URL
	luciURL  *url.URL
	password string
	rt       *PinnedRoundTripper
	timeout  time.Duration

	jarMu sync.RWMutex
	jar   *cookiejar.Jar
}

// NewAuthenticator creates an Authenticator bound to one verified endpoint.
func NewAuthenticator(dev Device, endpoint string, password string, rt *PinnedRoundTripper) (*Authenticator, error) {
	u, err := url.Parse(endpoint)
	if err != nil {
		return nil, err
	}
	luciURL, err := url.Parse(strings.TrimRight(u.String(), "/") + "/cgi-bin/luci/")
	if err != nil {
		return nil, err
	}
	jar, err := cookiejar.New(nil)
	if err != nil {
		return nil, err
	}
	return &Authenticator{
		device:   dev,
		endpoint: u,
		luciURL:  luciURL,
		password: password,
		rt:       rt,
		timeout:  DefaultLoginTimeout,
		jar:      jar,
	}, nil
}

// Jar returns the currently active upstream CookieJar.
func (a *Authenticator) Jar() *cookiejar.Jar {
	a.jarMu.RLock()
	defer a.jarMu.RUnlock()
	return a.jar
}

// ExportAuthCookies snapshots the current upstream sysauth* cookies so they can
// be migrated when hot-swapping to another verified endpoint of the same router.
func (a *Authenticator) ExportAuthCookies() []*http.Cookie {
	jar := a.Jar()
	if jar == nil {
		return nil
	}
	var out []*http.Cookie
	for _, c := range jar.Cookies(a.luciURL) {
		if isUpstreamAuthCookie(c.Name) && c.Value != "" {
			cp := *c
			cp.Domain = ""
			cp.Path = "/cgi-bin/luci/"
			cp.Secure = true
			cp.HttpOnly = true
			out = append(out, &cp)
		}
	}
	return out
}

// ImportAuthCookies seeds upstream sysauth* cookies into this authenticator's jar
// scoped to its pinned LuCI endpoint URL.
func (a *Authenticator) ImportAuthCookies(cookies []*http.Cookie) {
	if len(cookies) == 0 {
		return
	}
	jar := a.Jar()
	if jar == nil {
		return
	}
	jar.SetCookies(a.luciURL, cookies)
}

// CurrentAuthCookie returns the active sysauth* cookie value (or empty string)
// to allow concurrent 403 callers to detect an already-completed refresh.
func (a *Authenticator) CurrentAuthCookie() string {
	jar := a.Jar()
	if jar == nil {
		return ""
	}
	for _, c := range jar.Cookies(a.luciURL) {
		if isUpstreamAuthCookie(c.Name) && c.Value != "" {
			return c.Name + "=" + c.Value
		}
	}
	return ""
}

// EnsureLogin executes a serialized single login attempt and verifies the
// resulting session against /cgi-bin/luci/admin/status/overview (Spec §6.2).
// If prevAuthCookie differs from the current active cookie once the mutex is
// acquired, another goroutine already refreshed the session and no extra POST is sent.
func (a *Authenticator) EnsureLogin(ctx context.Context, prevAuthCookie string) error {
	a.mu.Lock()
	defer a.mu.Unlock()

	if cur := a.CurrentAuthCookie(); cur != "" && cur != prevAuthCookie {
		return nil
	}

	loginCtx, cancel := context.WithTimeout(ctx, a.timeout)
	defer cancel()

	candJar, err := cookiejar.New(nil)
	if err != nil {
		return err
	}

	client := &http.Client{
		Transport: a.rt,
		Jar:       candJar,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			// Never auto-follow redirects on login POST (prevents credential/cookie leak).
			return http.ErrUseLastResponse
		},
	}

	form := url.Values{}
	form.Set("luci_username", a.device.Username)
	form.Set("luci_password", a.password)

	loginURL := strings.TrimRight(a.endpoint.String(), "/") + "/cgi-bin/luci/"
	req, err := http.NewRequestWithContext(loginCtx, http.MethodPost, loginURL, strings.NewReader(form.Encode()))
	if err != nil {
		return a.fail(0, "构造登录请求失败", err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Origin", a.endpoint.Scheme+"://"+a.endpoint.Host)
	req.Header.Set("Referer", loginURL)
	req.Header.Set("User-Agent", "LuCIShell/1.0")

	resp, err := client.Do(req)
	if err != nil {
		var mismatch *SPKIMismatchError
		if errors.As(err, &mismatch) {
			return a.fail(0, "路由器公钥指纹不匹配，已中止登录", mismatch)
		}
		if errors.Is(err, context.DeadlineExceeded) || errors.Is(loginCtx.Err(), context.DeadlineExceeded) {
			return a.fail(0, "登录超时（8 秒未响应），请检查网络后重试", err)
		}
		return a.fail(0, "连接路由器失败", err)
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 8192))
	_ = resp.Body.Close()

	// Check that LuCI actually issued a sysauth* cookie (path may be "/" or "/cgi-bin/luci/").
	hasAuthCookie := false
	for _, c := range candJar.Cookies(a.luciURL) {
		if isUpstreamAuthCookie(c.Name) && c.Value != "" {
			hasAuthCookie = true
			break
		}
	}
	if !hasAuthCookie {
		reason := "用户名或密码错误（或路由器开启了额外验证），已停止自动重试"
		if resp.StatusCode >= 500 {
			reason = fmt.Sprintf("路由器返回异常状态 HTTP %d", resp.StatusCode)
		}
		return a.fail(resp.StatusCode, reason, nil)
	}

	// Verify the candidate session against a known protected resource (Spec §6.2.2).
	verifyURL := strings.TrimRight(a.endpoint.String(), "/") + "/cgi-bin/luci/admin/status/overview"
	vreq, err := http.NewRequestWithContext(loginCtx, http.MethodGet, verifyURL, nil)
	if err != nil {
		return a.fail(0, "构造会话验证请求失败", err)
	}
	vreq.Header.Set("User-Agent", "LuCIShell/1.0")

	vresp, err := client.Do(vreq)
	if err != nil {
		return a.fail(0, "会话验真请求失败", err)
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(vresp.Body, 8192))
	_ = vresp.Body.Close()

	if vresp.StatusCode != http.StatusOK ||
		strings.EqualFold(strings.TrimSpace(vresp.Header.Get("X-Luci-Login-Required")), "yes") {
		return a.fail(vresp.StatusCode, "用户名或密码错误（或路由器开启了额外验证），已停止自动重试", nil)
	}

	// Publish verified jar atomically.
	a.jarMu.Lock()
	a.jar = candJar
	a.jarMu.Unlock()
	return nil
}

func (a *Authenticator) fail(status int, reason string, err error) *AuthFailedError {
	return &AuthFailedError{
		DeviceID:   a.device.ID,
		DeviceName: a.device.Name,
		Endpoint:   a.endpoint.String(),
		StatusCode: status,
		Reason:     reason,
		Err:        err,
	}
}

func isUpstreamAuthCookie(name string) bool {
	return strings.HasPrefix(strings.ToLower(strings.TrimSpace(name)), "sysauth")
}
