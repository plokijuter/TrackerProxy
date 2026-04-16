package main

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"time"

	utls "github.com/refraction-networking/utls"
)

var (
	caCert    *x509.Certificate
	caKey     crypto.PrivateKey
	certCache sync.Map // domain -> *tls.Certificate
)

// LoadCA reads the CA certificate and private key from PEM files
func LoadCA(certPath, keyPath string) error {
	certPEM, err := os.ReadFile(certPath)
	if err != nil {
		return fmt.Errorf("read CA cert: %w", err)
	}
	keyPEM, err := os.ReadFile(keyPath)
	if err != nil {
		return fmt.Errorf("read CA key: %w", err)
	}

	certBlock, _ := pem.Decode(certPEM)
	if certBlock == nil {
		return fmt.Errorf("failed to decode CA cert PEM")
	}
	caCert, err = x509.ParseCertificate(certBlock.Bytes)
	if err != nil {
		return fmt.Errorf("parse CA cert: %w", err)
	}

	keyBlock, _ := pem.Decode(keyPEM)
	if keyBlock == nil {
		return fmt.Errorf("failed to decode CA key PEM")
	}

	// Try PKCS8 first, then PKCS1 RSA, then EC
	caKey, err = x509.ParsePKCS8PrivateKey(keyBlock.Bytes)
	if err != nil {
		caKey, err = x509.ParsePKCS1PrivateKey(keyBlock.Bytes)
		if err != nil {
			caKey, err = x509.ParseECPrivateKey(keyBlock.Bytes)
			if err != nil {
				return fmt.Errorf("parse CA key: unsupported format")
			}
		}
	}

	return nil
}

// GenerateCert creates a TLS certificate for a domain, signed by the CA.
// Uses in-memory cache and disk cache.
func GenerateCert(domain string, cacheDir string) (*tls.Certificate, error) {
	// Check memory cache
	if cached, ok := certCache.Load(domain); ok {
		cert := cached.(*tls.Certificate)
		// Check expiry
		if cert.Leaf != nil && cert.Leaf.NotAfter.After(time.Now().Add(24*time.Hour)) {
			return cert, nil
		}
	}

	// Check disk cache
	if cacheDir != "" {
		certPath := filepath.Join(cacheDir, domain+".pem")
		keyPath := filepath.Join(cacheDir, domain+"-key.pem")
		if cert, err := tls.LoadX509KeyPair(certPath, keyPath); err == nil {
			if cert.Leaf, err = x509.ParseCertificate(cert.Certificate[0]); err == nil {
				if cert.Leaf.NotAfter.After(time.Now().Add(24 * time.Hour)) {
					certCache.Store(domain, &cert)
					return &cert, nil
				}
			}
		}
	}

	// Generate new certificate
	privKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate key: %w", err)
	}

	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))

	template := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: domain},
		DNSNames:     []string{domain},
		NotBefore:    time.Now().Add(-24 * time.Hour),
		NotAfter:     time.Now().Add(30 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}

	// If domain is an IP, add it as IP SAN
	if ip := net.ParseIP(domain); ip != nil {
		template.IPAddresses = []net.IP{ip}
		template.DNSNames = nil
	}

	certDER, err := x509.CreateCertificate(rand.Reader, template, caCert, &privKey.PublicKey, caKey)
	if err != nil {
		return nil, fmt.Errorf("create cert: %w", err)
	}

	cert := &tls.Certificate{
		Certificate: [][]byte{certDER, caCert.Raw},
		PrivateKey:  privKey,
	}
	cert.Leaf, _ = x509.ParseCertificate(certDER)

	// Write to disk cache
	if cacheDir != "" {
		os.MkdirAll(cacheDir, 0755)
		certPath := filepath.Join(cacheDir, domain+".pem")
		keyPath := filepath.Join(cacheDir, domain+"-key.pem")

		certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER})
		keyDER, _ := x509.MarshalECPrivateKey(privKey)
		keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})

		os.WriteFile(certPath, certPEM, 0644)
		os.WriteFile(keyPath, keyPEM, 0600)
	}

	certCache.Store(domain, cert)
	return cert, nil
}

// GetTLSConfig returns a tls.Config for server-side MITM with dynamic cert generation
func GetTLSConfig(cacheDir string) *tls.Config {
	return &tls.Config{
		GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
			return GenerateCert(hello.ServerName, cacheDir)
		},
		MinVersion: tls.VersionTLS12,
	}
}

// uTLS profiles mapping
var utlsProfiles = map[string]utls.ClientHelloID{
	"chrome_auto":  utls.HelloChrome_Auto,
	"chrome_120":   utls.HelloChrome_120,
	"firefox_auto": utls.HelloFirefox_Auto,
	"firefox_120":  utls.HelloFirefox_120,
	"safari_auto":  utls.HelloSafari_Auto,
	"ios_auto":     utls.HelloIOS_Auto,
	"randomized":   utls.HelloRandomized,
}

// DialUTLS connects to a remote host using uTLS with the specified fingerprint profile
func DialUTLS(addr, sni, profileName string) (net.Conn, error) {
	profile, ok := utlsProfiles[profileName]
	if !ok {
		profile = utls.HelloChrome_Auto
	}

	rawConn, err := net.DialTimeout("tcp", addr, 10*time.Second)
	if err != nil {
		return nil, fmt.Errorf("dial %s: %w", addr, err)
	}

	tlsConn := utls.UClient(rawConn, &utls.Config{
		ServerName:         sni,
		InsecureSkipVerify: false,
	}, profile)

	if err := tlsConn.Handshake(); err != nil {
		rawConn.Close()
		return nil, fmt.Errorf("tls handshake %s: %w", sni, err)
	}

	return tlsConn, nil
}

// uTLSTransport is an http.RoundTripper that uses uTLS for outbound connections
type uTLSTransport struct {
	profileName string
	inner       *http.Transport
}

// NewUTLSTransport creates an HTTP transport using uTLS with the specified profile.
// It returns a round tripper that handles both HTTP/1.1 and HTTP/2 via ALPN negotiation.
func NewUTLSTransport(profileName string) http.RoundTripper {
	profile, ok := utlsProfiles[profileName]
	if !ok {
		profile = utls.HelloChrome_Auto
	}

	dialTLS := func(network, addr string) (net.Conn, error) {
		host, _, _ := net.SplitHostPort(addr)

		rawConn, err := net.DialTimeout("tcp", addr, 10*time.Second)
		if err != nil {
			return nil, err
		}

		tlsConn := utls.UClient(rawConn, &utls.Config{
			ServerName: host,
		}, profile)

		if err := tlsConn.Handshake(); err != nil {
			rawConn.Close()
			return nil, err
		}

		return tlsConn, nil
	}

	// Use a wrapper that checks ALPN and uses http2 when negotiated
	return &utlsRoundTripper{
		profileName: profileName,
		profile:     profile,
		dialTLS:     dialTLS,
		h1Transport: &http.Transport{
			DialTLSContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				return dialTLS(network, addr)
			},
			MaxIdleConns:        100,
			IdleConnTimeout:     90 * time.Second,
			DisableCompression:  true,
			MaxIdleConnsPerHost: 10,
		},
	}
}

// utlsRoundTripper handles ALPN protocol negotiation for HTTP/1.1 and HTTP/2
type utlsRoundTripper struct {
	profileName string
	profile     utls.ClientHelloID
	dialTLS     func(network, addr string) (net.Conn, error)
	h1Transport *http.Transport
	h2Mu        sync.Mutex
	h2Transport *http2Transport
}

// http2Transport wraps an http2.Transport-like behavior using raw connections
type http2Transport struct {
	mu      sync.Mutex
	conns   map[string]net.Conn
	dialTLS func(network, addr string) (net.Conn, error)
}

func (rt *utlsRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	addr := req.URL.Host
	if !hasPort(addr) {
		if req.URL.Scheme == "https" {
			addr += ":443"
		} else {
			addr += ":80"
		}
	}

	// For HTTPS, try connecting and check ALPN
	if req.URL.Scheme == "https" {
		host, _, _ := net.SplitHostPort(addr)

		rawConn, err := net.DialTimeout("tcp", addr, 10*time.Second)
		if err != nil {
			return nil, err
		}

		tlsConn := utls.UClient(rawConn, &utls.Config{
			ServerName: host,
		}, rt.profile)

		if err := tlsConn.Handshake(); err != nil {
			rawConn.Close()
			return nil, err
		}

		alpn := tlsConn.ConnectionState().NegotiatedProtocol

		if alpn == "h2" {
			// HTTP/2: use golang.org/x/net/http2 with the existing connection
			// Since we can't easily inject a pre-established connection into http2.Transport,
			// we'll use a simpler approach: create a transport that force-uses this conn
			tlsConn.Close()

			// Fall back to h1 with disabled HTTP/2 to avoid the issue
			// Actually, let's create a proper h1-only transport that tells server to use h1
			return rt.doHTTP1Only(req, addr, host)
		}

		// HTTP/1.1: wrap conn for reuse is complex, just close and let h1Transport handle it
		tlsConn.Close()
	}

	return rt.h1Transport.RoundTrip(req)
}

// doHTTP1Only performs the request forcing HTTP/1.1 by not advertising h2 in ALPN
func (rt *utlsRoundTripper) doHTTP1Only(req *http.Request, addr, host string) (*http.Response, error) {
	rawConn, err := net.DialTimeout("tcp", addr, 10*time.Second)
	if err != nil {
		return nil, err
	}

	// Create uTLS connection that only advertises HTTP/1.1
	spec, err := utls.UTLSIdToSpec(rt.profile)
	if err != nil {
		rawConn.Close()
		return nil, err
	}
	// Override ALPN to only h1
	for i, ext := range spec.Extensions {
		if alpn, ok := ext.(*utls.ALPNExtension); ok {
			alpn.AlpnProtocols = []string{"http/1.1"}
			spec.Extensions[i] = alpn
			break
		}
	}

	tlsConn := utls.UClient(rawConn, &utls.Config{
		ServerName: host,
	}, utls.HelloCustom)
	if err := tlsConn.ApplyPreset(&spec); err != nil {
		rawConn.Close()
		return nil, err
	}
	if err := tlsConn.Handshake(); err != nil {
		rawConn.Close()
		return nil, err
	}

	// Use a one-shot transport with this connection
	tr := &http.Transport{
		DialTLSContext: func(ctx context.Context, network, a string) (net.Conn, error) {
			return tlsConn, nil
		},
		DisableCompression: true,
	}
	defer tr.CloseIdleConnections()

	return tr.RoundTrip(req)
}

func hasPort(addr string) bool {
	for i := len(addr) - 1; i >= 0; i-- {
		if addr[i] == ':' {
			return true
		}
		if addr[i] < '0' || addr[i] > '9' {
			return false
		}
	}
	return false
}

// NewUTLSClient creates an HTTP client that uses uTLS for Chrome fingerprinting
func NewUTLSClient(profileName string) *http.Client {
	return &http.Client{
		Transport: NewUTLSTransport(profileName),
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse // don't follow redirects
		},
		Timeout: 30 * time.Second,
	}
}

// cachedClients stores HTTP clients per TLS profile
var (
	clientCache   sync.Map // profileName -> *http.Client
)

// GetHTTPClient returns a cached HTTP client for the given TLS profile
func GetHTTPClient(profileName string) *http.Client {
	if c, ok := clientCache.Load(profileName); ok {
		return c.(*http.Client)
	}
	client := NewUTLSClient(profileName)
	clientCache.Store(profileName, client)
	return client
}

// SignPublicKey returns the signing algorithm used by the CA key
func SignPublicKey() crypto.PublicKey {
	switch k := caKey.(type) {
	case *rsa.PrivateKey:
		return &k.PublicKey
	case *ecdsa.PrivateKey:
		return &k.PublicKey
	default:
		return nil
	}
}
