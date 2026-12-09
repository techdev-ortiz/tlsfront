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
	"sync"
	"time"

	"github.com/techdev-ortiz/tlsfront/internal/tlsfront"
)

var version = "dev"

// connSnap is the short per-connection summary used with -conns > 1.
type connSnap struct {
	HandshakeMS float64 `json:"handshake_ms"`
	Bytes       int64   `json:"bytes"`
	Seconds     float64 `json:"seconds"`
	MBps        float64 `json:"mib_per_sec"`
	Stop        string  `json:"stop"`
	Error       string  `json:"error,omitempty"`
}

// parallelResult holds the sum of all connections.
type parallelResult struct {
	Conns   int        `json:"conns"`
	Bytes   int64      `json:"bytes"`
	Seconds float64    `json:"seconds"`
	MBps    float64    `json:"mib_per_sec"`
	Bitps   float64    `json:"mbit_per_sec"`
	PerConn []connSnap `json:"per_conn"`
}

type report struct {
	Time        string                  `json:"time"`
	Target      string                  `json:"target"`
	SNI         string                  `json:"sni"`
	ALPN        string                  `json:"alpn"`
	Host        string                  `json:"host"`
	TLSVersion  string                  `json:"tls_version"`
	Cipher      string                  `json:"cipher"`
	HandshakeMS float64                 `json:"handshake_ms"`
	Ping        tlsfront.PingResult     `json:"ping"`
	Len         tlsfront.TransferResult `json:"len"`
	Parallel    *parallelResult         `json:"parallel,omitempty"`
	Errors      []string                `json:"errors,omitempty"`
}

// connOutcome is what one connection reports back to main.
type connOutcome struct {
	index       int
	handshakeMS float64
	tlsVersion  string
	cipher      string
	ping        tlsfront.PingResult
	len         tlsfront.TransferResult
	errors      []string
}

func main() {
	dialAddr := flag.String("dial", "", "IP:puerto del servidor (obligatorio), por ejemplo 185.93.69.221:4443")
	sni := flag.String("sni", "cubaeduca.cu", "SNI del ClientHello; \"\" para no enviar SNI")
	alpn := flag.String("alpn", "", "ALPN a ofrecer: h2, http/1.1, h2,http/1.1 o vacío")
	tls12 := flag.Bool("tls12", false, "forzar TLS 1.2")
	insecure := flag.Bool("insecure", true, "no validar el certificado del servidor")
	hostHdr := flag.String("host", "", "valor de Host a anunciar (prueba de domain fronting)")
	timeout := flag.Duration("timeout", 10*time.Second, "tiempo máximo del dial y de cada ping")
	hsTimeout := flag.Duration("handshake", 15*time.Second, "tiempo máximo del handshake TLS")
	pings := flag.Int("pings", 10, "número de pings por conexión")
	nbytes := flag.Int64("bytes", 10<<20, "bytes de relleno a pedir en la prueba de velocidad")
	dur := flag.Duration("dur", 40*time.Second, "duración total de la prueba de velocidad")
	idle := flag.Duration("idle", 8*time.Second, "para la prueba si no llega ni un byte en este tiempo")
	conns := flag.Int("conns", 1, "número de conexiones TLS en paralelo")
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
	if *conns < 1 {
		fail("-conns debe ser 1 o más")
	}
	if *conns > 32 {
		fail("-conns no puede pasar de 32")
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

	if !*jsonOut {
		fmt.Printf("objetivo : %s\n", *dialAddr)
		fmt.Printf("sni      : %s\n", orNone(*sni))
		fmt.Printf("alpn     : %s\n", orNone(*alpn))
		fmt.Printf("host     : %s\n", orNone(*hostHdr))
		fmt.Printf("conns    : %d\n", *conns)
		fmt.Printf("dur      : %s | idle %s\n", *dur, *idle)
	}

	var printMu sync.Mutex
	out := make([]connOutcome, *conns)
	var wg sync.WaitGroup
	startAll := time.Now()
	for i := 0; i < *conns; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			out[i] = runConn(cfg, connOpts{
				index:   i,
				prefix:  *conns > 1,
				addr:    *dialAddr,
				sni:     *sni,
				alpn:    *alpn,
				host:    *hostHdr,
				timeout: *timeout,
				hs:      *hsTimeout,
				pings:   *pings,
				bytes:   *nbytes,
				dur:     *dur,
				idle:    *idle,
				text:    !*jsonOut,
				print:   &printMu,
			})
		}(i)
	}
	wg.Wait()
	wall := time.Since(startAll).Seconds()

	rep.HandshakeMS = out[0].handshakeMS
	rep.TLSVersion = out[0].tlsVersion
	rep.Cipher = out[0].cipher
	rep.Ping = out[0].ping
	rep.Len = out[0].len
	for _, o := range out {
		rep.Errors = append(rep.Errors, o.errors...)
	}

	if *conns > 1 {
		pr := &parallelResult{Conns: *conns, Seconds: wall}
		for _, o := range out {
			pr.Bytes += o.len.Bytes
			pr.PerConn = append(pr.PerConn, connSnap{
				HandshakeMS: o.handshakeMS,
				Bytes:       o.len.Bytes,
				Seconds:     o.len.ElapsedS,
				MBps:        o.len.MBps,
				Stop:        o.len.Stop,
				Error:       o.len.Error,
			})
		}
		if wall > 0 {
			pr.MBps = float64(pr.Bytes) / wall / (1 << 20)
			pr.Bitps = float64(pr.Bytes) * 8 / wall / 1e6
		}
		rep.Parallel = pr
		if !*jsonOut {
			printMu.Lock()
			fmt.Printf("total    : %d bytes en %.2f s = %.2f MiB/s (%.1f Mbit/s) con %d conexiones\n",
				pr.Bytes, wall, pr.MBps, pr.Bitps, *conns)
			printMu.Unlock()
		}
	}

	if *jsonOut {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(rep); err != nil {
			fail("json: %v", err)
		}
	}
}

type connOpts struct {
	index   int
	prefix  bool
	addr    string
	sni     string
	alpn    string
	host    string
	timeout time.Duration
	hs      time.Duration
	pings   int
	bytes   int64
	dur     time.Duration
	idle    time.Duration
	text    bool
	print   *sync.Mutex
}

func (o connOpts) printf(format string, a ...any) {
	if !o.text {
		return
	}
	o.print.Lock()
	defer o.print.Unlock()
	if o.prefix {
		fmt.Printf("[c%d] ", o.index+1)
	}
	fmt.Printf(format, a...)
}

func runConn(cfg *tls.Config, o connOpts) connOutcome {
	res := connOutcome{index: o.index}
	d := &net.Dialer{Timeout: o.timeout}
	raw, err := d.Dial("tcp", o.addr)
	if err != nil {
		res.errors = append(res.errors, fmt.Sprintf("dial: %v", err))
		return res
	}
	defer raw.Close()

	conn := tls.Client(raw, cfg)
	hsStart := time.Now()
	if err := conn.SetDeadline(hsStart.Add(o.hs)); err != nil {
		res.errors = append(res.errors, "handshake deadline: "+err.Error())
		return res
	}
	if err := conn.Handshake(); err != nil {
		res.errors = append(res.errors, fmt.Sprintf("handshake TLS: %v", err))
		return res
	}
	res.handshakeMS = float64(time.Since(hsStart).Microseconds()) / 1000.0
	// Remove the handshake deadline: each later phase sets its own.
	if err := conn.SetDeadline(time.Time{}); err != nil {
		res.errors = append(res.errors, "clear deadline: "+err.Error())
		return res
	}
	st := conn.ConnectionState()
	res.tlsVersion = tls.VersionName(st.Version)
	res.cipher = tls.CipherSuiteName(st.CipherSuite)
	o.printf("tls      : %s, cifrado %s, handshake %.1f ms\n", res.tlsVersion, res.cipher, res.handshakeMS)

	if o.host != "" {
		if err := tlsfront.HostEcho(conn, o.host, o.timeout); err != nil {
			res.errors = append(res.errors, "host: "+err.Error())
			o.printf("host     : ERROR %v\n", err)
		} else {
			o.printf("host     : el servidor vio el Host anunciado\n")
		}
	}

	pr := tlsfront.Ping(conn, o.pings, 32, o.timeout)
	res.ping = pr
	o.printf("ping     : %d/%d ok | min %.1f ms | medio %.1f ms | max %.1f ms\n",
		pr.OK, pr.Sent, pr.MinMS, pr.AvgMS, pr.MaxMS)
	if len(pr.Errors) > 0 {
		o.printf("ping err : %v\n", pr.Errors)
	}
	res.errors = append(res.errors, pr.Errors...)

	if pr.OK == 0 {
		res.errors = append(res.errors, "len: omitido, ningún ping respondió")
		o.printf("len      : omitido, ningún ping respondió\n")
		return res
	}

	tr := tlsfront.Transfer(conn, uint32(o.bytes), o.dur, o.idle, func(p tlsfront.TransferResult) {
		if !o.text || p.Stop != "" {
			return
		}
		o.printf("t+%.0fs %.3f MiB/s %d bytes\n", p.ElapsedS, p.MBps, p.Bytes)
	})
	res.len = tr
	o.printf("len      : %d/%d bytes en %.2f s = %.3f MiB/s (%.2f Mbit/s) completo=%v stop=%s\n",
		tr.Bytes, tr.Wanted, tr.ElapsedS, tr.MBps, tr.Bitps, tr.Complete, tr.Stop)
	if tr.Stop != tlsfront.StopComplete && tr.IdleS > 0 {
		o.printf("len gap  : último byte hace %.2f s\n", tr.IdleS)
	}
	if tr.Error != "" {
		o.printf("len err  : %s\n", tr.Error)
		res.errors = append(res.errors, "len: "+tr.Error)
	} else if tr.Stop == tlsfront.StopDur {
		o.printf("len stop : se alcanzó -dur; no es un error de red\n")
	} else if tr.Stop == tlsfront.StopIdle {
		o.printf("len stop : %.1f s sin recibir bytes (-idle)\n", o.idle.Seconds())
	}
	conn.Close()
	return res
}

func orNone(s string) string {
	if s == "" {
		return "(ninguno)"
	}
	return s
}
