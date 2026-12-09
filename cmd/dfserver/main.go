// dfserver: servidor TLS de pruebas para el experimento de SNI / camuflaje.
package main

import (
	"bytes"
	"crypto/tls"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"time"

	"github.com/techdev-ortiz/tlsfront/internal/tlsfront"
)

var version = "dev"

func main() {
	listen := flag.String("listen", ":4443", "dirección de escucha, por ejemplo :4443")
	certFile := flag.String("cert", "", "certificado PEM; si falta se genera uno autofirmado")
	keyFile := flag.String("key", "", "clave PEM del certificado")
	idle := flag.Duration("idle", 120*time.Second, "espera máxima entre peticiones de una conexión")
	showVersion := flag.Bool("version", false, "muestra la versión y sale")
	flag.Parse()

	if *showVersion {
		fmt.Println("dfserver", version)
		return
	}
	log.SetFlags(log.LstdFlags | log.Lmicroseconds)
	log.SetPrefix("dfserver ")

	var cert tls.Certificate
	var err error
	switch {
	case *certFile != "" && *keyFile != "":
		cert, err = tls.LoadX509KeyPair(*certFile, *keyFile)
		if err != nil {
			log.Fatalf("no se pudo cargar el certificado: %v", err)
		}
		log.Printf("certificado cargado de %s y %s", *certFile, *keyFile)
	case *certFile == "" && *keyFile == "":
		cert, err = tlsfront.SelfSigned("cubaeduca.cu", "localhost")
		if err != nil {
			log.Fatalf("no se pudo generar el certificado autofirmado: %v", err)
		}
		log.Printf("certificado autofirmado generado en memoria (CN=cubaeduca.cu)")
	default:
		log.Fatalf("usa -cert y -key juntos, o ninguno de los dos")
	}

	ln, err := tls.Listen("tcp", *listen, tlsfront.NewServerConfig(cert))
	if err != nil {
		log.Fatalf("no se pudo escuchar en %s: %v", *listen, err)
	}
	log.Printf("escuchando en %s (TLS, alpn=h2,http/1.1)", *listen)
	log.Printf("versión %s", version)

	for {
		conn, err := ln.Accept()
		if err != nil {
			log.Printf("accept: %v", err)
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				continue
			}
			continue
		}
		go handle(conn, *idle)
	}
}

func handle(raw net.Conn, idle time.Duration) {
	defer raw.Close()
	tconn, ok := raw.(*tls.Conn)
	if !ok {
		return
	}
	if err := tconn.SetDeadline(time.Now().Add(idle)); err != nil {
		log.Printf("deadline: %v", err)
	}
	if err := tconn.Handshake(); err != nil {
		log.Printf("handshake fallido desde %s: %v", hostOnly(raw.RemoteAddr()), err)
		return
	}
	st := tconn.ConnectionState()
	sni := st.ServerName
	if sni == "" {
		sni = "(ninguno)"
	}
	alpn := st.NegotiatedProtocol
	if alpn == "" {
		alpn = "(ninguno)"
	}
	ip := hostOnly(raw.RemoteAddr())
	log.Printf("conn ip=%s sni=%q alpn=%q tls=%s cifrado=%s", ip, sni, alpn,
		tls.VersionName(st.Version), tls.CipherSuiteName(st.CipherSuite))

	pad := bytes.Repeat([]byte{'#'}, 32<<10)
	for {
		if err := tconn.SetReadDeadline(time.Now().Add(idle)); err != nil {
			log.Printf("conn ip=%s deadline: %v", ip, err)
			return
		}
		typ, n, err := tlsfront.ReadHeader(tconn)
		if err != nil {
			if err != io.EOF {
				log.Printf("conn ip=%s fin: %v", ip, err)
			} else {
				log.Printf("conn ip=%s fin: EOF", ip)
			}
			return
		}
		if n > tlsfront.DefaultMaxBody {
			log.Printf("conn ip=%s marco %s demasiado grande (%d bytes)", ip, tlsfront.Name(typ), n)
			return
		}
		body := make([]byte, n)
		if _, err := io.ReadFull(tconn, body); err != nil {
			log.Printf("conn ip=%s cuerpo truncado: %v", ip, err)
			return
		}
		switch typ {
		case tlsfront.TypePing:
			if err := tlsfront.WriteFrame(tconn, tlsfront.TypePong, body); err != nil {
				log.Printf("conn ip=%s pong: %v", ip, err)
				return
			}
		case tlsfront.TypeEcho:
			if err := tlsfront.WriteFrame(tconn, tlsfront.TypeEcho, body); err != nil {
				log.Printf("conn ip=%s echo: %v", ip, err)
				return
			}
		case tlsfront.TypeHost:
			log.Printf("conn ip=%s host=%q", ip, string(body))
			if err := tlsfront.WriteFrame(tconn, tlsfront.TypeHost, body); err != nil {
				log.Printf("conn ip=%s host: %v", ip, err)
				return
			}
		case tlsfront.TypeLen:
			count, err := tlsfront.DecodeLenRequest(body)
			if err != nil {
				log.Printf("conn ip=%s len: %v", ip, err)
				return
			}
			if count > tlsfront.MaxLenRequest {
				log.Printf("conn ip=%s len=%d por encima del máximo; recortado a %d", ip, count, tlsfront.MaxLenRequest)
				count = tlsfront.MaxLenRequest
			}
			start := time.Now()
			if err := tlsfront.WriteHeader(tconn, tlsfront.TypeData, count); err != nil {
				log.Printf("conn ip=%s len cabecera: %v", ip, err)
				return
			}
			if err := tconn.SetWriteDeadline(time.Now().Add(5 * time.Minute)); err != nil {
				log.Printf("conn ip=%s deadline: %v", ip, err)
				return
			}
			var sent uint32
			for sent < count {
				chunk := pad
				if rest := count - sent; uint32(len(chunk)) > rest {
					chunk = chunk[:rest]
				}
				if _, err := tconn.Write(chunk); err != nil {
					log.Printf("conn ip=%s len escritura: %v", ip, err)
					return
				}
				sent += uint32(len(chunk))
			}
			log.Printf("conn ip=%s len=%d enviado en %s", ip, count, time.Since(start).Round(time.Millisecond))
		default:
			log.Printf("conn ip=%s tipo desconocido %d", ip, typ)
			return
		}
	}
}

func hostOnly(a net.Addr) string {
	if a == nil {
		return "?"
	}
	h, _, err := net.SplitHostPort(a.String())
	if err != nil {
		return a.String()
	}
	return h
}
