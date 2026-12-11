package core

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"
)

const (
	SchemaVersion = 1

	// SSHVerifyCommand prints the canonical Base64 SHA-256 SPKI fingerprint of
	// OpenWrt's uHTTPd leaf certificate directly on the router.
	SSHVerifyCommand = "openssl x509 -in /etc/uhttpd.crt -pubkey -noout | openssl pkey -pubin -outform der | openssl dgst -sha256 -binary | openssl enc -base64"
)

var (
	ErrDuplicateSPKI      = errors.New("spki fingerprint already bound to another device")
	ErrDeviceNotFound     = errors.New("device not found")
	ErrInvalidEndpoint    = errors.New("endpoint must be an explicit IPv4 address using HTTPS")
	ErrInvalidSPKI        = errors.New("spki_sha256 must be a valid 32-byte Base64 SHA-256 digest")
	ErrSecretNotFound     = errors.New("secret not found")
	ErrKeychainRequired   = errors.New("system keychain unavailable")
	ErrNoEndpoints        = errors.New("at least one IPv4 endpoint is required")
	ErrMissingDeviceName  = errors.New("device name is required")
	ErrMissingUsername    = errors.New("username is required")
)

// SecretStore abstracts system keychain storage (e.g., mygo.Secrets) with an
// optional in-memory fallback when no OS credential store exists.
type SecretStore interface {
	Get(key string) (string, error)
	Set(key string, value string) error
	Delete(key string) error
	Persistent() bool
}

// MemorySecretStore keeps secrets only for the lifetime of the current process.
type MemorySecretStore struct {
	mu   sync.RWMutex
	data map[string]string
}

func NewMemorySecretStore() *MemorySecretStore {
	return &MemorySecretStore{data: make(map[string]string)}
}

func (m *MemorySecretStore) Get(key string) (string, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	v, ok := m.data[key]
	if !ok {
		return "", ErrSecretNotFound
	}
	return v, nil
}

func (m *MemorySecretStore) Set(key, value string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.data[key] = value
	return nil
}

func (m *MemorySecretStore) Delete(key string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.data, key)
	return nil
}

func (m *MemorySecretStore) Persistent() bool { return false }

// ConfigFile represents the persisted devices.json schema (v1.0 §4.1).
type ConfigFile struct {
	SchemaVersion   int      `json:"schema_version"`
	DefaultDeviceID string   `json:"default_device_id"`
	LastDeviceID    string   `json:"last_device_id"`
	Devices         []Device `json:"devices"`
}

// Device holds non-secret router metadata; password lives in SecretStore.
type Device struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	Endpoints   []string `json:"endpoints"`
	Username    string   `json:"username"`
	PasswordRef string   `json:"password_ref"`
	SPKISHA256  string   `json:"spki_sha256"`
	UpdatedAt   string   `json:"updated_at"`
}

// ShortSPKI returns a compact display prefix/suffix for UI cards.
func (d Device) ShortSPKI() string {
	s := strings.TrimSpace(d.SPKISHA256)
	if len(s) <= 20 {
		return s
	}
	return s[:14] + "…" + s[len(s)-5:]
}

// NormalizeEndpoint validates and normalizes an IPv4 endpoint into
// "https://<ipv4>:<port>" (default port 443). Plain http:// and hostnames are
// rejected in v1.
func NormalizeEndpoint(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", ErrInvalidEndpoint
	}
	lower := strings.ToLower(s)
	if strings.HasPrefix(lower, "http://") {
		return "", fmt.Errorf("%w: plaintext http:// is disallowed", ErrInvalidEndpoint)
	}
	if !strings.Contains(s, "://") {
		s = "https://" + s
	}
	u, err := url.Parse(s)
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrInvalidEndpoint, err)
	}
	if !strings.EqualFold(u.Scheme, "https") {
		return "", fmt.Errorf("%w: unsupported scheme %q", ErrInvalidEndpoint, u.Scheme)
	}
	if u.User != nil || (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" {
		return "", fmt.Errorf("%w: unexpected path, query, or userinfo", ErrInvalidEndpoint)
	}
	host := u.Hostname()
	addr, err := netip.ParseAddr(host)
	if err != nil || !addr.Is4() {
		return "", fmt.Errorf("%w: %q is not an IPv4 address", ErrInvalidEndpoint, host)
	}
	port := u.Port()
	if port == "" {
		port = "443"
	} else {
		var p int
		if _, err := fmt.Sscanf(port, "%d", &p); err != nil || p < 1 || p > 65535 || fmt.Sprintf("%d", p) != port {
			return "", fmt.Errorf("%w: invalid port %q", ErrInvalidEndpoint, port)
		}
	}
	return fmt.Sprintf("https://%s:%s", addr.String(), port), nil
}

// EndpointHostPort strips the https:// prefix for compact UI display.
func EndpointHostPort(endpoint string) string {
	u, err := url.Parse(endpoint)
	if err != nil {
		return endpoint
	}
	if u.Port() == "443" || u.Port() == "" {
		return u.Hostname()
	}
	return u.Host
}

// NormalizeSPKI validates a Base64-encoded 32-byte SHA-256 SPKI fingerprint.
func NormalizeSPKI(raw string) (string, []byte, error) {
	s := strings.TrimSpace(raw)
	s = strings.TrimPrefix(s, "sha256/")
	s = strings.TrimPrefix(s, "SHA256:")
	s = strings.TrimSpace(s)
	if s == "" {
		return "", nil, ErrInvalidSPKI
	}
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		b, err = base64.RawStdEncoding.DecodeString(s)
		if err != nil {
			return "", nil, fmt.Errorf("%w: %v", ErrInvalidSPKI, err)
		}
	}
	if len(b) != 32 {
		return "", nil, fmt.Errorf("%w: got %d bytes, want 32", ErrInvalidSPKI, len(b))
	}
	return base64.StdEncoding.EncodeToString(b), b, nil
}

// ConfigStore manages atomic persistence of devices.json and keychain secrets.
type ConfigStore struct {
	mu      sync.Mutex
	path    string
	secrets SecretStore
	cfg     ConfigFile
}

// OpenConfigStore loads (or initializes) devices.json at path with 0600 permissions.
func OpenConfigStore(path string, secrets SecretStore) (*ConfigStore, error) {
	if secrets == nil {
		secrets = NewMemorySecretStore()
	}
	s := &ConfigStore{
		path:    path,
		secrets: secrets,
		cfg:     ConfigFile{SchemaVersion: SchemaVersion},
	}
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return s, nil
		}
		return nil, fmt.Errorf("read config: %w", err)
	}
	var cfg ConfigFile
	if err := json.Unmarshal(data, &cfg); err != nil {
		return nil, fmt.Errorf("parse config: %w", err)
	}
	if cfg.SchemaVersion == 0 {
		cfg.SchemaVersion = SchemaVersion
	}
	s.cfg = cfg
	return s, nil
}

func (s *ConfigStore) Path() string           { return s.path }
func (s *ConfigStore) SecretsPersistent() bool { return s.secrets.Persistent() }

// Snapshot returns a deep copy of the current configuration.
func (s *ConfigStore) Snapshot() ConfigFile {
	s.mu.Lock()
	defer s.mu.Unlock()
	cp := s.cfg
	cp.Devices = make([]Device, len(s.cfg.Devices))
	for i, d := range s.cfg.Devices {
		d.Endpoints = slices.Clone(d.Endpoints)
		cp.Devices[i] = d
	}
	return cp
}

// GetDevice returns a device by ID.
func (s *ConfigStore) GetDevice(id string) (Device, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, d := range s.cfg.Devices {
		if d.ID == id {
			d.Endpoints = slices.Clone(d.Endpoints)
			return d, true
		}
	}
	return Device{}, false
}

// ResolveStartupDevice picks default_device_id first, then last_device_id (Spec §4.2).
func (s *ConfigStore) ResolveStartupDevice() (Device, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	find := func(id string) (Device, bool) {
		if id == "" {
			return Device{}, false
		}
		for _, d := range s.cfg.Devices {
			if d.ID == id {
				d.Endpoints = slices.Clone(d.Endpoints)
				return d, true
			}
		}
		return Device{}, false
	}
	if d, ok := find(s.cfg.DefaultDeviceID); ok {
		return d, true
	}
	if d, ok := find(s.cfg.LastDeviceID); ok {
		return d, true
	}
	return Device{}, false
}

// GetPassword retrieves a device's password from SecretStore.
func (s *ConfigStore) GetPassword(dev Device) (string, error) {
	ref := dev.PasswordRef
	if ref == "" {
		ref = "luci-shell:" + dev.ID
	}
	return s.secrets.Get(ref)
}

// UpsertDevice validates, stores password (if passwordProvided is true), and atomically writes devices.json.
func (s *ConfigStore) UpsertDevice(dev Device, password string, passwordProvided bool, makeDefault bool) (Device, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	dev.Name = strings.TrimSpace(dev.Name)
	if dev.Name == "" {
		return Device{}, ErrMissingDeviceName
	}
	dev.Username = strings.TrimSpace(dev.Username)
	if dev.Username == "" {
		return Device{}, ErrMissingUsername
	}
	if len(dev.Endpoints) == 0 {
		return Device{}, ErrNoEndpoints
	}

	normEndpoints := make([]string, 0, len(dev.Endpoints))
	seenEP := make(map[string]struct{}, len(dev.Endpoints))
	for _, raw := range dev.Endpoints {
		if strings.TrimSpace(raw) == "" {
			continue
		}
		norm, err := NormalizeEndpoint(raw)
		if err != nil {
			return Device{}, err
		}
		if _, dup := seenEP[norm]; dup {
			continue
		}
		seenEP[norm] = struct{}{}
		normEndpoints = append(normEndpoints, norm)
	}
	if len(normEndpoints) == 0 {
		return Device{}, ErrNoEndpoints
	}
	dev.Endpoints = normEndpoints

	normSPKI, _, err := NormalizeSPKI(dev.SPKISHA256)
	if err != nil {
		return Device{}, err
	}
	dev.SPKISHA256 = normSPKI

	isNew := strings.TrimSpace(dev.ID) == ""
	if isNew {
		dev.ID = generateDeviceID(dev.Name)
	}
	if dev.PasswordRef == "" {
		dev.PasswordRef = "luci-shell:" + dev.ID
	}

	// Enforce unique SPKI across distinct devices (Spec §4.2).
	for _, existing := range s.cfg.Devices {
		if existing.ID != dev.ID && existing.SPKISHA256 == dev.SPKISHA256 {
			return Device{}, fmt.Errorf("%w (%s)", ErrDuplicateSPKI, existing.Name)
		}
	}

	dev.UpdatedAt = time.Now().Format(time.RFC3339)

	if passwordProvided {
		if err := s.secrets.Set(dev.PasswordRef, password); err != nil {
			return Device{}, fmt.Errorf("store password: %w", err)
		}
	}

	idx := -1
	for i, existing := range s.cfg.Devices {
		if existing.ID == dev.ID {
			idx = i
			break
		}
	}
	if idx >= 0 {
		s.cfg.Devices[idx] = dev
	} else {
		s.cfg.Devices = append(s.cfg.Devices, dev)
	}

	if makeDefault {
		s.cfg.DefaultDeviceID = dev.ID
	} else if s.cfg.DefaultDeviceID == dev.ID && !isNew {
		// Caller explicitly unchecked default on existing default device.
		s.cfg.DefaultDeviceID = ""
	}

	if err := s.saveLocked(); err != nil {
		return Device{}, err
	}
	dev.Endpoints = slices.Clone(dev.Endpoints)
	return dev, nil
}

// SetDefaultDevice updates default_device_id atomically.
func (s *ConfigStore) SetDefaultDevice(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if id != "" {
		found := false
		for _, d := range s.cfg.Devices {
			if d.ID == id {
				found = true
				break
			}
		}
		if !found {
			return ErrDeviceNotFound
		}
	}
	s.cfg.DefaultDeviceID = id
	return s.saveLocked()
}

// MarkLastDevice records the most recently entered device.
func (s *ConfigStore) MarkLastDevice(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.cfg.LastDeviceID = id
	return s.saveLocked()
}

// DeleteDevice removes a device from config and deletes its stored secret.
func (s *ConfigStore) DeleteDevice(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	idx := -1
	var target Device
	for i, d := range s.cfg.Devices {
		if d.ID == id {
			idx = i
			target = d
			break
		}
	}
	if idx < 0 {
		return ErrDeviceNotFound
	}
	s.cfg.Devices = append(s.cfg.Devices[:idx], s.cfg.Devices[idx+1:]...)
	if s.cfg.DefaultDeviceID == id {
		s.cfg.DefaultDeviceID = ""
	}
	if s.cfg.LastDeviceID == id {
		s.cfg.LastDeviceID = ""
	}
	if err := s.saveLocked(); err != nil {
		return err
	}
	if target.PasswordRef != "" {
		_ = s.secrets.Delete(target.PasswordRef)
	}
	return nil
}

func (s *ConfigStore) saveLocked() error {
	if s.path == "" {
		return nil
	}
	dir := filepath.Dir(s.path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create config dir: %w", err)
	}
	data, err := json.MarshalIndent(s.cfg, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal config: %w", err)
	}
	data = append(data, '\n')

	tmp, err := os.CreateTemp(dir, ".devices-*.tmp")
	if err != nil {
		return fmt.Errorf("create temp config: %w", err)
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()

	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("chmod temp config: %w", err)
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write temp config: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("sync temp config: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temp config: %w", err)
	}
	if err := os.Rename(tmpName, s.path); err != nil {
		return fmt.Errorf("replace config: %w", err)
	}
	cleanup = false
	return nil
}

func generateDeviceID(name string) string {
	var b strings.Builder
	lastDash := false
	for _, r := range strings.ToLower(name) {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9':
			b.WriteRune(r)
			lastDash = false
		default:
			if !lastDash && b.Len() > 0 {
				b.WriteByte('-')
				lastDash = true
			}
		}
		if b.Len() >= 20 {
			break
		}
	}
	slug := strings.Trim(b.String(), "-")
	if slug == "" {
		slug = "router"
	}
	var rnd [4]byte
	_, _ = rand.Read(rnd[:])
	return fmt.Sprintf("%s-%s", slug, hex.EncodeToString(rnd[:]))
}
