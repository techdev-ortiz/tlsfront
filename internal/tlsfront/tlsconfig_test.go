package tlsfront

import (
	"crypto/tls"
	"net"
	"testing"
	"time"
)

type hello struct {
	name    string
	protos  []string
	version uint16
}

// startServer starts a TLS server on a random port and returns its address and
// a channel that receives one hello per connection.
func startServer(t *testing.T) (string, <-chan hello) {
	t.Helper()
	cert, err := SelfSigned("cubaeduca.cu", "localhost")
	if err != nil {
		t.Fatal(err)
	}
	cfg := NewServerConfig(cert)
	hellos := make(chan hello, 8)
	cfg.GetConfigForClient = func(chi *tls.ClientHelloInfo) (*tls.Config, error) {
		h := hello{name: chi.ServerName, protos: chi.SupportedProtos}
		for _, v := range chi.SupportedVersions {
			if v > h.version {
				h.version = v
			}
		}
		hellos <- h
		return nil, nil
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				tc := tls.Server(c, cfg)
				tc.SetDeadline(time.Now().Add(5 * time.Second))
				_ = tc.Handshake()
				tc.Close()
			}(c)
		}
	}()
	return ln.Addr().String(), hellos
}

func dial(t *testing.T, addr string, o ClientOptions) tls.ConnectionState {
	t.Helper()
	cfg, err := NewClientConfig(o)
	if err != nil {
		t.Fatal(err)
	}
	d := &net.Dialer{Timeout: 5 * time.Second}
	raw, err := d.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	conn := tls.Client(raw, cfg)
	if err := conn.Handshake(); err != nil {
		t.Fatalf("handshake: %v", err)
	}
	return conn.ConnectionState()
}

func TestClientHelloSNI(t *testing.T) {
	addr, hellos := startServer(t)
	_ = dial(t, addr, ClientOptions{SNI: "cubaeduca.cu", Insecure: true})
	if h := <-hellos; h.name != "cubaeduca.cu" {
		t.Fatalf("server saw SNI %q, want cubaeduca.cu", h.name)
	}
}

func TestClientHelloNoSNI(t *testing.T) {
	addr, hellos := startServer(t)
	_ = dial(t, addr, ClientOptions{SNI: "", Insecure: true})
	h := <-hellos
	if h.name != "" {
		t.Fatalf("server saw SNI %q, want empty", h.name)
	}
	if len(h.protos) != 0 {
		t.Fatalf("server saw ALPN %v, want none", h.protos)
	}
}

func TestClientHelloALPN(t *testing.T) {
	addr, hellos := startServer(t)
	st := dial(t, addr, ClientOptions{SNI: "cubaeduca.cu", ALPN: "h2", Insecure: true})
	h := <-hellos
	if len(h.protos) != 1 || h.protos[0] != "h2" {
		t.Fatalf("server saw ALPN %v, want [h2]", h.protos)
	}
	if st.NegotiatedProtocol != "h2" {
		t.Fatalf("negotiated %q, want h2", st.NegotiatedProtocol)
	}

	addr2, hellos2 := startServer(t)
	st2 := dial(t, addr2, ClientOptions{SNI: "cubaeduca.cu", ALPN: "h2,http/1.1", Insecure: true})
	h2 := <-hellos2
	if len(h2.protos) != 2 || h2.protos[0] != "h2" || h2.protos[1] != "http/1.1" {
		t.Fatalf("server saw ALPN %v", h2.protos)
	}
	if st2.NegotiatedProtocol != "h2" {
		t.Fatalf("negotiated %q, want h2", st2.NegotiatedProtocol)
	}

	addr3, hellos3 := startServer(t)
	st3 := dial(t, addr3, ClientOptions{SNI: "cubaeduca.cu", ALPN: "http/1.1", Insecure: true})
	h3 := <-hellos3
	if len(h3.protos) != 1 || h3.protos[0] != "http/1.1" {
		t.Fatalf("server saw ALPN %v", h3.protos)
	}
	if st3.NegotiatedProtocol != "http/1.1" {
		t.Fatalf("negotiated %q, want http/1.1", st3.NegotiatedProtocol)
	}
}

func TestClientHelloTLS12(t *testing.T) {
	addr, hellos := startServer(t)
	st := dial(t, addr, ClientOptions{SNI: "cubaeduca.cu", TLS12: true, Insecure: true})
	h := <-hellos
	if h.version != tls.VersionTLS12 {
		t.Fatalf("top version 0x%04x, want TLS 1.2", h.version)
	}
	if st.Version != tls.VersionTLS12 {
		t.Fatalf("negotiated 0x%04x, want TLS 1.2", st.Version)
	}
}

func TestClientHelloDefaultVersion(t *testing.T) {
	addr, hellos := startServer(t)
	st := dial(t, addr, ClientOptions{SNI: "cubaeduca.cu", Insecure: true})
	h := <-hellos
	if h.version <= tls.VersionTLS12 {
		t.Fatalf("top version 0x%04x, want better than TLS 1.2", h.version)
	}
	if st.Version <= tls.VersionTLS12 {
		t.Fatalf("negotiated 0x%04x", st.Version)
	}
}

func TestParseALPN(t *testing.T) {
	for _, s := range []string{"", " ", ","} {
		got, err := ParseALPN(s)
		if err != nil || len(got) != 0 {
			t.Fatalf("ParseALPN(%q) = %v, %v", s, got, err)
		}
	}
	got, err := ParseALPN(" h2 , http/1.1 ")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0] != "h2" || got[1] != "http/1.1" {
		t.Fatalf("got %v", got)
	}
	if _, err := ParseALPN("h 2"); err == nil {
		t.Fatal("bad token accepted")
	}
}
