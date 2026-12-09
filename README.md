# tlsfront — prueba de SNI/Host contra el DPI (ETECSA)

Herramientas pequeñas en Go (solo biblioteca estándar) para medir si una conexión
TLS hacia **nuestro** servidor, con SNI de otro dominio, pasa por la línea móvil
cubana. El proyecto **mide**; no demuestra nada por sí solo.

> Uso previsto: tu propia línea y tu propio VPS. El camuflaje de tráfico puede ir
> contra los términos del operador. Anota siempre el saldo antes y después.

Versión **v0.2.0**. Documentación completa en español (instalación, tabla de
resultados y diseño de la fase 2):
<https://tlsfront-mirror-0z6gix-preview.freebuff.site/README.md>.

## Qué hay

| Binario | Plataformas | Qué hace |
|---|---|---|
| `dfserver` | linux/amd64, linux/arm64 | Escucha TLS en `-listen` (defecto `:4443`). Certificado autofirmado si no usas `-cert`/`-key`. Registra IP, SNI, ALPN y versión TLS por conexión. |
| `dfclient` | linux/arm64, linux/armv7, linux/amd64, windows/amd64 | TLS con `-sni` (defecto `cubaeduca.cu`), 10 pings y una transferencia medida. `-conns N` abre N conexiones en paralelo. |

Protocolo: 1 byte de tipo + 4 bytes big-endian de longitud + cuerpo.
`ping`=1, `pong`=2, `echo`=3, `len`=4, `data`=5, `host`=7.

```bash
make test     # tests de framing, ClientHello y transferencia
make build    # binarios en dist/
make sha256   # dist/SHA256SUMS
```

## Binarios y SHA-256 (v0.2.0)

Espejo: <https://tlsfront-mirror-0z6gix-preview.freebuff.site/>

| Archivo | SHA-256 |
|---|---|
| `dfserver-linux-amd64` | `647a47d2d5475cd8801e8e23a4cf9fc8dc9d67d3b39aa5b7e20d8f7c253de838` |
| `dfserver-linux-arm64` | `270e15ecbaff77f315110001bf0acd4e92d9a86a4dd34e512c14bc5df5ebd1c9` |
| `dfclient-linux-arm64` | `5130f4bcec93cb2f3497e94858ba9c4b1567a3e1e8270be179838c78aea28c54` |
| `dfclient-linux-armv7` | `1692b353fbed9f721b899eb762158b381be69d5026d782db4d225d71808b6c5e` |
| `dfclient-linux-amd64` | `0c6291bac178f4e0c563f0baf77ea7b333756d63aa1ee9113ffc62e44d849ba1` |
| `dfclient-windows-amd64.exe` | `6211127f426504d24283190c910f6a2dd2a3cb338ed941ae7c96375a268145c1` |

## Cambios de v0.2.0

Antes una sola fecha límite de 10 s cubría handshake, pings y transferencia, y la
transferencia moría con `i/o timeout` en líneas lentas. Ahora cada fase tiene su
fecha límite: dial `-timeout`, handshake `-handshake` (15 s), cada ping `-timeout`
y la transferencia `-dur` (40 s) más `-idle` (8 s sin un byte).

`Transfer` devuelve el tiempo real de la transferencia y el motivo de parada:
`complete`, `dur` (no es error), `idle` o `error`. Nuevos flags `-conns`,
`-handshake`, `-idle`. El servidor escribe en bloques de 32 KiB con fecha de
escritura renovada y no cierra la conexión al terminar `len`.

El protocolo no cambió: el cliente nuevo habla con el servidor viejo y al revés.

## Primera prueba (Termux arm64)

```bash
pkg install -y curl coreutils
curl -fL -O https://tlsfront-mirror-0z6gix-preview.freebuff.site/dfclient-linux-arm64
chmod +x dfclient-linux-arm64
sha256sum dfclient-linux-arm64
./dfclient-linux-arm64 -dial 185.93.69.221:4443
./dfclient-linux-arm64 -dial 185.93.69.221:4443 -conns 3
```

## Fase 2

Domain fronting: solo diseño, sin código. Ver [docs/fase-2.md](docs/fase-2.md).

## Estructura

```
cmd/dfserver/        servidor TLS de pruebas
cmd/dfclient/        cliente de medición
internal/tlsfront/   framing, TLS, certificado autofirmado, sesiones
docs/fase-2.md       diseño de la fase 2
Makefile             compilación cruzada + tests + sha256
```
