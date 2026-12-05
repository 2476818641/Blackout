package controller

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	"google.golang.org/grpc/credentials"
)

const (
	CertFile = "data/cert/server.crt"
	KeyFile  = "data/cert/server.key"
)

type certificateStore struct {
	certFile string
	keyFile  string
	mu       sync.Mutex
	current  atomic.Pointer[tls.Certificate]
}

var controllerCertificates = certificateStore{certFile: CertFile, keyFile: KeyFile}

// reload publishes a replacement only after validating it. Handshakes can keep
// using the last valid certificate if a renewal hook runs during a failed write.
func (s *certificateStore) reload() error {
	s.mu.Lock()
	defer s.mu.Unlock()

	cert, err := tls.LoadX509KeyPair(s.certFile, s.keyFile)
	if err != nil {
		return fmt.Errorf("load controller TLS certificate %s and key %s: %w", s.certFile, s.keyFile, err)
	}
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		return fmt.Errorf("parse controller TLS certificate: %w", err)
	}
	now := time.Now()
	if now.Before(leaf.NotBefore) || now.After(leaf.NotAfter) {
		return fmt.Errorf("controller TLS certificate is outside its validity period")
	}
	cert.Leaf = leaf
	s.current.Store(&cert)
	return nil
}

func (s *certificateStore) loadTLSConfig() (*tls.Config, error) {
	if err := s.reload(); err != nil {
		return nil, err
	}
	return &tls.Config{
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
			cert := s.current.Load()
			if cert == nil || cert.Leaf == nil {
				return nil, fmt.Errorf("controller TLS certificate is not loaded")
			}
			if time.Now().After(cert.Leaf.NotAfter) {
				return nil, fmt.Errorf("controller TLS certificate has expired")
			}
			return cert, nil
		},
		MinVersion: tls.VersionTLS12,
	}, nil
}

// LoadTLSConfig requires a usable certificate before the controller starts.
func LoadTLSConfig() (*tls.Config, error) {
	return controllerCertificates.loadTLSConfig()
}

// ReloadTLS updates HTTP and gRPC certificates for subsequent handshakes.
func ReloadTLS() error {
	return controllerCertificates.reload()
}

func NewTLSCredentials(config *tls.Config) credentials.TransportCredentials {
	return credentials.NewTLS(config)
}
