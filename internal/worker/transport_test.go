package worker

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"math/big"
	"net"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestControllerTransportVerification(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewUnstartedServer(nil)
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}
	srv.StartTLS()
	defer srv.Close()
	addr := strings.TrimPrefix(srv.URL, "https://")
	w := New("test", addr, "token", "none", 0)
	if err := w.ConfigureTransport("", false); err != nil {
		t.Fatal(err)
	}
	if err := w.Connect(); err == nil {
		t.Fatal("untrusted TLS certificate must be rejected")
	}
	sum := sha256.Sum256(srv.TLS.Certificates[0].Certificate[0])
	pin := hex.EncodeToString(sum[:])
	if err := w.ConfigureTransport("", false, pin); err != nil {
		t.Fatal(err)
	}
	if err := w.Connect(); err != nil {
		t.Fatalf("matching pin rejected: %v", err)
	}
	w.conn.Close()
	if err := w.ConfigureTransport("", false, strings.Repeat("0", 64)); err != nil {
		t.Fatal(err)
	}
	if err := w.Connect(); err == nil {
		t.Fatal("incorrect certificate pin accepted")
	}
	if err := w.ConfigureTransport("", true); err != nil {
		t.Fatal(err)
	}
	if err := w.Connect(); err != nil {
		t.Fatal(err)
	}
	w.conn.Close()

	plain := httptest.NewServer(nil)
	defer plain.Close()
	w = New("test", strings.TrimPrefix(plain.URL, "http://"), "token", "none", 0)
	if err := w.Connect(); err == nil {
		t.Fatal("plaintext must be rejected by default")
	}
}

// TestPinnedVerifierUsesDialedName 回归：pin 校验必须使用**实际拨号的服务端名称**
// （ConnectionState.ServerName），而不是配置时捕获的 host。
// 环境迁移会运行时替换 w.controller，捕获旧 host 会让新控制端永远校验失败。
func TestPinnedVerifierUsesDialedName(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(7),
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		DNSNames:     []string{"new.controller.test"},
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(leaf.Raw)
	pin := hex.EncodeToString(sum[:])
	verify := verifyPinnedController(pin)

	state := func(name string, cert *x509.Certificate) tls.ConnectionState {
		return tls.ConnectionState{ServerName: name, PeerCertificates: []*x509.Certificate{cert}}
	}
	if err := verify(state("new.controller.test", leaf)); err != nil {
		t.Fatalf("migrated controller name rejected: %v", err)
	}
	if err := verify(state("old.controller.test", leaf)); err == nil {
		t.Fatal("certificate issued for another name must be rejected")
	}
	if err := verify(state("", leaf)); err != nil {
		t.Fatalf("no-SNI connection should still verify by pin: %v", err)
	}
	if err := verifyPinnedController(strings.Repeat("0", 64))(state("new.controller.test", leaf)); err == nil {
		t.Fatal("fingerprint mismatch must be rejected")
	}
	expired := *leaf
	expired.NotAfter = time.Now().Add(-time.Minute)
	if err := verify(state("new.controller.test", &expired)); err == nil {
		t.Fatal("expired certificate must be rejected")
	}
	if err := verify(tls.ConnectionState{}); err == nil {
		t.Fatal("missing peer certificate must be rejected")
	}
}

func TestConfigureTransportOptions(t *testing.T) {
	w := New("test", "localhost:9090", "token", "none", 0)
	if err := w.ConfigureTransport("missing.pem", false); err == nil {
		t.Fatal("missing CA accepted")
	}
	if err := w.ConfigureTransport("missing.pem", true); err == nil {
		t.Fatal("CA and plaintext accepted")
	}
	if err := w.ConfigureTransport("", true, strings.Repeat("0", 64)); err == nil {
		t.Fatal("pin and plaintext accepted")
	}
	if err := w.ConfigureTransport("", false, "invalid"); err == nil {
		t.Fatal("invalid pin accepted")
	}
	if err := w.ConfigureTransport("missing.pem", false, strings.Repeat("0", 64)); err == nil {
		t.Fatal("CA and pin accepted together")
	}
	if w.controllerTLS.MinVersion != tls.VersionTLS12 {
		t.Fatal("TLS minimum version changed")
	}
	if _, _, err := net.SplitHostPort(w.controller); err != nil {
		t.Fatal(err)
	}
}
