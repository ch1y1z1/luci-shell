package core

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// CertInfo describes the observed leaf certificate on a router endpoint.
type CertInfo struct {
	SPKISHA256 string
	NotBefore  time.Time
	NotAfter   time.Time
	Expired    bool
	Subject    string
	TLSVersion uint16
}

// SPKIMismatchError indicates a TLS endpoint presented a different leaf public
// key than the pinned SPKI fingerprint (e.g., phishing gateway on unknown Wi-Fi).
type SPKIMismatchError struct {
	Endpoint string
	Expected string
	Actual   string
}

func (e *SPKIMismatchError) Error() string {
	return fmt.Sprintf("SPKI_MISMATCH on %s: expected %s, got %s", e.Endpoint, e.Expected, e.Actual)
}

// ComputeSPKISHA256 computes the SHA-256 digest of a leaf certificate's raw
// SubjectPublicKeyInfo (DER bytes), matching OpenSSL's pubkey DER hash.
func ComputeSPKISHA256(cert *x509.Certificate) ([]byte, string, error) {
	if cert == nil || len(cert.RawSubjectPublicKeyInfo) == 0 {
		return nil, "", errors.New("certificate missing SubjectPublicKeyInfo")
	}
	sum := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
	return sum[:], base64.StdEncoding.EncodeToString(sum[:]), nil
}

// PinnedRoundTripper wraps an *http.Transport to guarantee every request is
// strictly HTTPS to the single pinned upstream host:port (no HTTP downgrade,
// no cross-host leakage).
type PinnedRoundTripper struct {
	Base       *http.Transport
	TargetHost string
}

func (p *PinnedRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.URL == nil || !strings.EqualFold(req.URL.Scheme, "https") {
		return nil, fmt.Errorf("disallowed upstream scheme: %v", req.URL)
	}
	if p.TargetHost != "" && !strings.EqualFold(req.URL.Host, p.TargetHost) {
		return nil, fmt.Errorf("disallowed upstream host %q (pinned to %q)", req.URL.Host, p.TargetHost)
	}
	return p.Base.RoundTrip(req)
}

// CloseIdleConnections releases idle sockets on the underlying transport.
func (p *PinnedRoundTripper) CloseIdleConnections() {
	if p != nil && p.Base != nil {
		p.Base.CloseIdleConnections()
	}
}

// NewPinnedTransport builds the unified SPKI-pinned HTTP transport shared by
// probing, auto-login, and loopback proxying (Spec §3.1).
func NewPinnedTransport(endpoint string, expectedSPKI string, onCert func(CertInfo)) (*PinnedRoundTripper, error) {
	normEP, err := NormalizeEndpoint(endpoint)
	if err != nil {
		return nil, err
	}
	u, err := url.Parse(normEP)
	if err != nil {
		return nil, err
	}
	expectedB64, expectedRaw, err := NormalizeSPKI(expectedSPKI)
	if err != nil {
		return nil, err
	}

	targetHost := u.Host
	dialer := &net.Dialer{
		Timeout:   2 * time.Second,
		KeepAlive: 30 * time.Second,
	}

	tr := &http.Transport{
		Proxy: nil, // Never follow system or environment proxy settings.
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			// Always dial the pinned IPv4:port directly, ignoring any Host override.
			return dialer.DialContext(ctx, "tcp4", targetHost)
		},
		ForceAttemptHTTP2:     false,
		MaxIdleConns:          16,
		MaxIdleConnsPerHost:   16,
		IdleConnTimeout:       60 * time.Second,
		TLSHandshakeTimeout:   2 * time.Second,
		ResponseHeaderTimeout: 10 * time.Second,
		TLSClientConfig: &tls.Config{
			MinVersion:             tls.VersionTLS12,
			InsecureSkipVerify:     true, // Custom cryptographic verification runs in VerifyConnection.
			SessionTicketsDisabled: true, // Disable TLS session resumption so every handshake verifies leaf SPKI.
			VerifyConnection: func(cs tls.ConnectionState) error {
				if len(cs.PeerCertificates) == 0 {
					return errors.New("server presented no TLS certificate")
				}
				leaf := cs.PeerCertificates[0]
				actualRaw, actualB64, err := ComputeSPKISHA256(leaf)
				if err != nil {
					return err
				}
				if subtle.ConstantTimeCompare(actualRaw, expectedRaw) != 1 {
					return &SPKIMismatchError{
						Endpoint: normEP,
						Expected: expectedB64,
						Actual:   actualB64,
					}
				}
				now := time.Now()
				info := CertInfo{
					SPKISHA256: actualB64,
					NotBefore:  leaf.NotBefore,
					NotAfter:   leaf.NotAfter,
					Expired:    now.After(leaf.NotAfter) || now.Before(leaf.NotBefore),
					Subject:    leaf.Subject.String(),
					TLSVersion: cs.Version,
				}
				if onCert != nil {
					onCert(info)
				}
				// Per Spec §3.1: do not hard-block expired certificates when SPKI matches;
				// surface a soft warning banner instead.
				return nil
			},
		},
	}

	return &PinnedRoundTripper{
		Base:       tr,
		TargetHost: targetHost,
	}, nil
}

// FetchEndpointCert connects via TLS ONLY (sending zero HTTP data or credentials)
// to read a router's leaf certificate SPKI SHA-256 fingerprint for first-time setup.
func FetchEndpointCert(ctx context.Context, rawEndpoint string) (CertInfo, error) {
	normEP, err := NormalizeEndpoint(rawEndpoint)
	if err != nil {
		return CertInfo{}, err
	}
	u, err := url.Parse(normEP)
	if err != nil {
		return CertInfo{}, err
	}

	d := &tls.Dialer{
		NetDialer: &net.Dialer{Timeout: 3 * time.Second},
		Config: &tls.Config{
			MinVersion:             tls.VersionTLS12,
			InsecureSkipVerify:     true,
			SessionTicketsDisabled: true,
		},
	}
	conn, err := d.DialContext(ctx, "tcp4", u.Host)
	if err != nil {
		return CertInfo{}, fmt.Errorf("tls connect %s: %w", u.Host, err)
	}
	defer conn.Close()

	tc, ok := conn.(*tls.Conn)
	if !ok {
		return CertInfo{}, errors.New("unexpected non-tls connection")
	}
	state := tc.ConnectionState()
	if len(state.PeerCertificates) == 0 {
		return CertInfo{}, errors.New("server returned no certificate")
	}
	leaf := state.PeerCertificates[0]
	_, b64, err := ComputeSPKISHA256(leaf)
	if err != nil {
		return CertInfo{}, err
	}
	now := time.Now()
	return CertInfo{
		SPKISHA256: b64,
		NotBefore:  leaf.NotBefore,
		NotAfter:   leaf.NotAfter,
		Expired:    now.After(leaf.NotAfter) || now.Before(leaf.NotBefore),
		Subject:    leaf.Subject.String(),
		TLSVersion: state.Version,
	}, nil
}
