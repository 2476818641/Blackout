package controller

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	pb "blackout/internal/proto"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/status"
)

// 测试用自签 PKI：CA + 叶证书（DNS/IP SAN），写入 certificateStore 的文件路径。
type testPKI struct {
	ca    *x509.Certificate
	caKey *ecdsa.PrivateKey
	store *certificateStore
}

func newTestPKI(t *testing.T) *testPKI {
	t.Helper()
	dir := t.TempDir()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Blackout Test CA"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	ca, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	p := &testPKI{
		ca:    ca,
		caKey: caKey,
		store: &certificateStore{certFile: filepath.Join(dir, "server.crt"), keyFile: filepath.Join(dir, "server.key")},
	}
	p.writeLeaf(t, now.Add(-time.Hour), now.Add(time.Hour), "controller.test", nil)
	return p
}

func (p *testPKI) writeLeaf(t *testing.T, notBefore, notAfter time.Time, dnsName string, ips []net.IP) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: dnsName},
		NotBefore:    notBefore,
		NotAfter:     notAfter,
		DNSNames:     []string{dnsName},
		IPAddresses:  ips,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, p.ca, &key.PublicKey, p.caKey)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p.store.certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p.store.keyFile, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0600); err != nil {
		t.Fatal(err)
	}
}

func (p *testPKI) clientTLS() *tls.Config {
	roots := x509.NewCertPool()
	roots.AddCert(p.ca)
	return &tls.Config{RootCAs: roots, ServerName: "controller.test", MinVersion: tls.VersionTLS12}
}

// TestControllerTLSGRPCAndHTTP 一次启动两套 TLS 服务（gRPC + HTTP 共用同一
// *tls.Config）。此前没有任何测试覆盖这条路径，而它的失败形态是"整站不可用"：
// gRPC 需要 ALPN h2，HTTP 需要 h2/http/1.1，配置被共享/克隆时容易出问题。
func TestControllerTLSGRPCAndHTTP(t *testing.T) {
	p := newTestPKI(t)
	config, err := p.store.loadTLSConfig()
	if err != nil {
		t.Fatal(err)
	}

	// gRPC over TLS
	grpcLis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := grpc.NewServer(grpc.Creds(NewTLSCredentials(config)))
	pb.RegisterNodeServiceServer(srv, &Ctrl{nodes: map[string]*NodeInfo{}, tasks: map[string]*TaskInfo{}})
	go func() { _ = srv.Serve(grpcLis) }()
	t.Cleanup(srv.Stop)

	conn, err := grpc.NewClient(grpcLis.Addr().String(), grpc.WithTransportCredentials(credentials.NewTLS(p.clientTLS())))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, err = pb.NewNodeServiceClient(conn).Heartbeat(ctx, &pb.HeartbeatRequest{WorkerId: "unknown", AuthToken: "bad"})
	// 业务错误（invalid token）说明 TLS + ALPN 协商成功；Unavailable 才是传输层失败。
	if status.Code(err) == codes.Unavailable {
		t.Fatalf("gRPC TLS handshake failed: %v", err)
	}

	// HTTP over TLS，同一份 config
	httpLis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	httpSrv := &http.Server{
		Handler:   securityHeaders(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })),
		TLSConfig: config,
	}
	go func() { _ = httpSrv.ServeTLS(httpLis, "", "") }()
	t.Cleanup(func() { _ = httpSrv.Close() })

	client := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{TLSClientConfig: p.clientTLS()}}
	resp, err := client.Get("https://" + httpLis.Addr().String() + "/")
	if err != nil {
		t.Fatalf("HTTPS request failed: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("HTTPS status = %d, want 204", resp.StatusCode)
	}
	if resp.TLS == nil || !resp.TLS.HandshakeComplete {
		t.Fatal("response did not complete a TLS handshake")
	}
}
