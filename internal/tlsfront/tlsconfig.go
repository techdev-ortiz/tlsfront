package tlsfront

import (
	"crypto/tls"
	"fmt"
	"strings"
)

// ClientOptions are the knobs that change the ClientHello.
type ClientOptions struct {
	// SNI is the server name sent in the handshake. Empty means no SNI.
	SNI string
	// ALPN is a comma separated list, for example "h2" or "h2,http/1.1".
	// Empty means the client offers no ALPN.
	ALPN string
	// TLS12 forces TLS 1.2 and nothing newer.
	TLS12 bool
	// Insecure skips server certificate verification.
	Insecure bool
}

// ParseALPN turns the -alpn flag value into a protocol list.
func ParseALPN(s string) ([]string, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, nil
	}
	var out []string
	for _, p := range strings.Split(s, ",") {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		if strings.ContainsAny(p, " \t") {
			return nil, fmt.Errorf("tlsfront: bad ALPN token %q", p)
		}
		out = append(out, p)
	}
	return out, nil
}

// NewClientConfig builds the TLS client configuration for the test.
//
// The certificate check is off by default in this test project, so the
// handshake only needs the SNI and ALPN we want to measure.
func NewClientConfig(o ClientOptions) (*tls.Config, error) {
	protos, err := ParseALPN(o.ALPN)
	if err != nil {
		return nil, err
	}
	cfg := &tls.Config{
		ServerName:         o.SNI,
		NextProtos:         protos,
		InsecureSkipVerify: o.Insecure, // test project: server uses a self-signed cert
		MinVersion:         tls.VersionTLS12,
	}
	if o.TLS12 {
		cfg.MaxVersion = tls.VersionTLS12
	}
	return cfg, nil
}

// NewServerConfig builds the server configuration. It offers both ALPN
// protocols so that the client can pick one, and it never asks for a client
// certificate.
func NewServerConfig(cert tls.Certificate) *tls.Config {
	return &tls.Config{
		Certificates: []tls.Certificate{cert},
		NextProtos:   []string{"h2", "http/1.1"},
		MinVersion:   tls.VersionTLS12,
	}
}
