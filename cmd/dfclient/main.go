// dfclient: cliente de pruebas que mide RTT y velocidad contra dfserver con un
// ClientHello de SNI configurable.
package main

import (
	"crypto/tls"
	"encoding/json"
	"flag"
	"fmt"
	"net"
	"os"
	"time"

	"github.com/techdev-ortiz/tlsfront/internal/tlsfront"
)

var version = "dev"

type report struct {
	Time       string                  `json:"time"`
	Target     string                  `json:"target"`
	SNI        string                  `json:"sni"`
	ALPN       string                  `json:"alpn"`
	Host       string                  `json:"host"`
	TLSVersion string                  `json:"tls_version"`
	Cipher     string                  `json:"cipher"`
	Ping       tlsfront.PingResult     `json:"ping"`
	Len        tlsfront.TransferResult `json:"len"`
	Errors     []string                `json:"errors,omitempty"`
}

func main() {
	dialAddr := flag.String("dial", "", "IP:puerto del servidor (obligatorio), por ejemplo 185.93.69.221:4443")
	sni := flag.String("sni", "cubaeduca.cu", "SNI del ClientHello; vacío para no enviar SNI")
	alpn := flag.String("alpn", "", "ALPN a ofrecer: h2, http/1.1, h2,http/1.1 o vacío")
	tls12 := flag.Bool("tls12", false, "forzar TLS 1.2")
	insecure := flag.Bool("insecure", true, "no validar el certificado del servidor")
	hostHdr := flag.String("host", "", "valor de Host a anunciar (prueba de domain fronting)")
	timeout := flag.Duration("timeout", 10*time.Second, "tiempo máximo por operación (dial, ping, handshake)")
	pings := flag.Int("pings", 10, "número de pings")
	nbytes := flag.Int64("bytes", 10<<20, "bytes de relleno a pedir en la prueba de velocidad")
	dur := flag.Duration("dur", 10*time.Second, "duración máxima de la prueba de velocidad")
	jsonOut := flag.Bool("json", false, "resumen en JSON")
	showVersion := flag.Bool("version", false, "muestra la versión y sale")
	flag.Parse()

	if *showVersion {
		fmt.Println("dfclient", version)
		return
	}
	fail := func(format string, a ...any) {
		fmt.Fprintf(os.Stderr, "dfclient: "+format+"\n", a...)
		os.Exit(1)
	}
	if *dialAddr == "" {
		fail("-dial es obligatorio, por ejemplo -dial 185.93.69.221:4443")
	}
	if *nbytes <= 0 {
		fail("-bytes debe ser mayor que 0")
	}
	if *nbytes > tlsfront.MaxLenRequest {
		fail("-bytes no puede pasar de %d", tlsfront.MaxLenRequest)
	}

	cfg, err := tlsfront.NewClientConfig(tlsfront.ClientOptions{
		SNI:      *sni,
		ALPN:     *alpn,
		TLS12:    *tls12,
		Insecure: *insecure,
	})
	if err != nil {
		fail("%v", err)
	}

	rep := report{
		Time:   time.Now().Format(time.RFC3339),
		Target: *dialAddr,
		SNI:    *sni,
		ALPN:   *alpn,
		Host:   *hostHdr,
	}

	d := &net.Dialer{Timeout: *timeout}
	raw, err := d.Dial("tcp", *dialAddr)
	if err != nil {
		fail("no se pudo conectar a %s: %v", *dialAddr, err)
	}
	defer raw.Close()

	conn := tls.Client(raw, cfg)
	if err := conn.SetDeadline(time.Now().Add(*timeout)); err != nil {
		fail("deadline: %v", err)
	}
	if err := conn.Handshake(); err != nil {
		fail("handshake TLS: %v", err)
	}
	st := conn.ConnectionState()
	rep.TLSVersion = tls.VersionName(st.Version)
	rep.Cipher = tls.CipherSuiteName(st.CipherSuite)

	if !*jsonOut {
		fmt.Printf("objetivo : %s\n", *dialAddr)
		fmt.Printf("sni      : %s\n", orNone(*sni))
		fmt.Printf("alpn     : %s\n", orNone(*alpn))
		fmt.Printf("host     : %s\n", orNone(*hostHdr))
		fmt.Printf("tls      : %s, cifrado %s\n", rep.TLSVersion, rep.Cipher)
	}

	if *hostHdr != "" {
		if err := tlsfront.HostEcho(conn, *hostHdr, *timeout); err != nil {
			rep.Errors = append(rep.Errors, "host: "+err.Error())
			if !*jsonOut {
				fmt.Printf("host     : ERROR %v\n", err)
			}
		} else if !*jsonOut {
			fmt.Printf("host     : el servidor vio el Host anunciado\n")
		}
	}

	pr := tlsfront.Ping(conn, *pings, 32, *timeout)
	rep.Ping = pr
	if !*jsonOut {
		fmt.Printf("ping     : %d/%d ok | min %.1f ms | medio %.1f ms | max %.1f ms\n",
			pr.OK, pr.Sent, pr.MinMS, pr.AvgMS, pr.MaxMS)
		if len(pr.Errors) > 0 {
			fmt.Printf("ping err : %v\n", pr.Errors)
		}
	}
	rep.Errors = append(rep.Errors, pr.Errors...)

	if pr.OK > 0 {
		tr := tlsfront.Transfer(conn, uint32(*nbytes), *dur)
		rep.Len = tr
		if !*jsonOut {
			fmt.Printf("len      : %d/%d bytes en %.2f s = %.2f MiB/s (%.1f Mbit/s) completo=%v\n",
				tr.Bytes, tr.Wanted, tr.ElapsedS, tr.MBps, tr.Bitps, tr.Complete)
			if tr.Error != "" {
				fmt.Printf("len err  : %s\n", tr.Error)
			}
		}
		if tr.Error != "" {
			rep.Errors = append(rep.Errors, "len: "+tr.Error)
		}
	} else {
		rep.Errors = append(rep.Errors, "len: omitido, ningún ping respondió")
		if !*jsonOut {
			fmt.Printf("len      : omitido, ningún ping respondió\n")
		}
	}
	conn.Close()

	if *jsonOut {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(rep); err != nil {
			fail("json: %v", err)
		}
	}
}

func orNone(s string) string {
	if s == "" {
		return "(ninguno)"
	}
	return s
}
