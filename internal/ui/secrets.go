package ui

import (
	"errors"
	"sync"

	"github.com/ch1y1z1/luci-shell/internal/core"
	"github.com/egoist/mygo"
)

const secretServiceName = "dev.ch1y1z1.lucishell"

// MyGoSecretStore wraps mygo.Secrets (macOS Keychain / Android Keystore AES-GCM /
// iOS Keychain / Windows CredMgr / Linux libsecret). If the host environment has
// no credential store (errors.ErrUnsupported), it falls back to memory-only mode
// and reports Persistent() == false so the UI warns the user explicitly.
type MyGoSecretStore struct {
	mod mygo.SecretsModule

	mu         sync.RWMutex
	memOnly    bool
	memBackend *core.MemorySecretStore
}

func NewMyGoSecretStore() *MyGoSecretStore {
	return &MyGoSecretStore{
		mod:        mygo.Secrets.Service(secretServiceName),
		memBackend: core.NewMemorySecretStore(),
	}
}

func (s *MyGoSecretStore) Get(key string) (string, error) {
	s.mu.RLock()
	memOnly := s.memOnly
	s.mu.RUnlock()
	if memOnly {
		return s.memBackend.Get(key)
	}
	b, err := s.mod.Get(key)
	if err != nil {
		if errors.Is(err, mygo.ErrSecretNotFound) {
			return "", core.ErrSecretNotFound
		}
		if errors.Is(err, errors.ErrUnsupported) {
			s.switchMemoryOnly()
			return s.memBackend.Get(key)
		}
		return "", err
	}
	return string(b), nil
}

func (s *MyGoSecretStore) Set(key, value string) error {
	s.mu.RLock()
	memOnly := s.memOnly
	s.mu.RUnlock()
	if memOnly {
		return s.memBackend.Set(key, value)
	}
	if err := s.mod.Set(key, []byte(value)); err != nil {
		if errors.Is(err, errors.ErrUnsupported) {
			s.switchMemoryOnly()
			return s.memBackend.Set(key, value)
		}
		return err
	}
	return nil
}

func (s *MyGoSecretStore) Delete(key string) error {
	s.mu.RLock()
	memOnly := s.memOnly
	s.mu.RUnlock()
	if memOnly {
		return s.memBackend.Delete(key)
	}
	err := s.mod.Delete(key)
	if errors.Is(err, errors.ErrUnsupported) {
		s.switchMemoryOnly()
		return s.memBackend.Delete(key)
	}
	if errors.Is(err, mygo.ErrSecretNotFound) {
		return nil
	}
	return err
}

func (s *MyGoSecretStore) Persistent() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return !s.memOnly
}

func (s *MyGoSecretStore) switchMemoryOnly() {
	s.mu.Lock()
	s.memOnly = true
	s.mu.Unlock()
}
