package controller

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestControllerTLSStartupAndReload(t *testing.T) {
	dir := t.TempDir()
	store := &certificateStore{certFile: filepath.Join(dir, "server.crt"), keyFile: filepath.Join(dir, "server.key")}
	if config, err := store.loadTLSConfig(); err == nil || config != nil {
		t.Fatal("missing certificate must fail startup")
	}
	if err := (&Ctrl{}).Start(nil); err == nil {
		t.Fatal("controller must reject startup without TLS configuration")
	}

	newKey := func() *ecdsa.PrivateKey {
		t.Helper()
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return key
	}
	now := time.Now()
	rootKey := newKey()
	root := &x509.Certificate{SerialNumber: big.NewInt(100), NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	rootDER, err := x509.CreateCertificate(rand.Reader, root, root, &rootKey.PublicKey, rootKey)
	if err != nil {
		t.Fatal(err)
	}
	root, err = x509.ParseCertificate(rootDER)
	if err != nil {
		t.Fatal(err)
	}
	writeFile := func(path string, data []byte) {
		t.Helper()
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	writeLeaf := func(serial int64, expires time.Time) {
		t.Helper()
		key := newKey()
		leaf := &x509.Certificate{SerialNumber: big.NewInt(serial), NotBefore: now.Add(-time.Hour), NotAfter: expires, DNSNames: []string{"controller.test"}, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
		der, err := x509.CreateCertificate(rand.Reader, leaf, root, &key.PublicKey, rootKey)
		if err != nil {
			t.Fatal(err)
		}
		keyDER, err := x509.MarshalECPrivateKey(key)
		if err != nil {
			t.Fatal(err)
		}
		writeFile(store.certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
		writeFile(store.keyFile, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}))
	}
	writeLeaf(1, now.Add(-time.Minute))
	if config, err := store.loadTLSConfig(); err == nil || config != nil {
		t.Fatal("expired certificate must fail startup")
	}
	writeLeaf(2, now.Add(time.Hour))
	config, err := store.loadTLSConfig()
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	server.Config.TLSConfig = config
	go func() { _ = server.Config.ServeTLS(server.Listener, "", "") }()
	t.Cleanup(func() { _ = server.Config.Close(); _ = server.Listener.Close() })
	roots := x509.NewCertPool()
	roots.AddCert(root)
	clientConfig := &tls.Config{RootCAs: roots, ServerName: "controller.test", MinVersion: tls.VersionTLS12}
	assertSerial := func(want int64) {
		t.Helper()
		conn, err := tls.Dial("tcp", server.Listener.Addr().String(), clientConfig)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		if got := conn.ConnectionState().PeerCertificates[0].SerialNumber.Int64(); got != want {
			t.Fatalf("certificate serial = %d, want %d", got, want)
		}
	}
	assertSerial(2)
	writeFile(store.keyFile, []byte("invalid key"))
	if err := store.reload(); err == nil {
		t.Fatal("invalid replacement key must be rejected")
	}
	assertSerial(2)
	writeLeaf(3, now.Add(2*time.Hour))
	if err := store.reload(); err != nil {
		t.Fatal(err)
	}
	assertSerial(3)
}
