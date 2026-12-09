# tlsfront — prueba de SNI/Host contra el DPI (ETECSA)

Herramientas pequeñas en Go (solo biblioteca estándar) para medir si una
conexión TLS hacia **nuestro** servidor, con SNI de otro dominio, pasa por la
línea móvil cubana. El proyecto **mide**; no demuestra nada por sí solo.

> Uso previsto: tu propia línea y tu propio VPS. El camuflaje de tráfico puede
> ir contra los términos del operador. Los resultados de una prueba no prueban
> que el tráfico sea gratis ni estable. Anota siempre el saldo antes y después.

Estado: **Fase 1 implementada** (`dfserver`, `dfclient`). **Fase 2 solo diseño**
(sección 7), sin código todavía.

---

## 1. Qué hace la Fase 1

| Binario | Plataformas | Qué hace |
|---|---|---|
| `dfserver` | linux/amd64, linux/arm64 | Escucha TLS en `-listen` (defecto `:4443`). Genera un certificado autofirmado al arrancar si no usas `-cert`/`-key`. Imprime por conexión: IP de origen, SNI, ALPN y versión TLS. |
| `dfclient` | linux/arm64, linux/armv7, linux/amd64, windows/amd64 | Abre TLS con `-sni` (defecto `cubaeduca.cu`), sin validar el certificado. Hace 10 pings (min/medio/max) y luego pide 10 MB durante 40 s midiendo velocidad. Con `-conns N` repite la prueba en N conexiones a la vez. |

Protocolo interno (1 byte de tipo + 4 bytes de longitud big-endian + cuerpo):

| Tipo | Valor | Dirección | Cuerpo |
|---|---|---|---|
| `ping` | 1 | cliente → servidor | bytes libres |
| `pong` | 2 | servidor → cliente | los mismos bytes del ping |
| `echo` | 3 | ambos | los mismos bytes |
| `len` | 4 | cliente → servidor | 4 bytes big-endian con N |
| `data` | 5 | servidor → cliente | cabecera con longitud N y después N bytes de relleno |
| `host` | 7 | ambos | valor de Host anunciado (prueba de domain fronting) |

## 2. Compilar

```bash
make test            # tests del framing y del ClientHello
make build           # binarios en dist/ (linux amd64/arm64/armv7, windows amd64)
make sha256          # dist/SHA256SUMS
```

Compilar a mano, por ejemplo para Termux:

```bash
GOOS=linux GOARCH=arm64 go build -trimpath -ldflags "-s -w" -o dfclient ./cmd/dfclient
```

## 3. Binarios publicados y SHA-256

Versión **v0.2.0**. Espejo público: <https://tlsfront-mirror-0z6gix-preview.freebuff.site/>
Código fuente: <https://github.com/techdev-ortiz/tlsfront>

Cambios de v0.2.0: cada fase tiene su propia fecha límite (antes una sola fecha de
10 s cortaba la transferencia y se veía como `i/o timeout`). Nuevos flags `-handshake`,
`-idle` y `-conns`. El protocolo no cambió: v0.2.0 habla con v0.1.0 en ambos sentidos.

| Archivo | URL (espejo) | SHA-256 |
|---|---|---|
| `dfserver-linux-amd64` | <https://tlsfront-mirror-0z6gix-preview.freebuff.site/dfserver-linux-amd64> | `647a47d2d5475cd8801e8e23a4cf9fc8dc9d67d3b39aa5b7e20d8f7c253de838` |
| `dfserver-linux-arm64` | <https://tlsfront-mirror-0z6gix-preview.freebuff.site/dfserver-linux-arm64> | `270e15ecbaff77f315110001bf0acd4e92d9a86a4dd34e512c14bc5df5ebd1c9` |
| `dfclient-linux-arm64` | <https://tlsfront-mirror-0z6gix-preview.freebuff.site/dfclient-linux-arm64> | `5130f4bcec93cb2f3497e94858ba9c4b1567a3e1e8270be179838c78aea28c54` |
| `dfclient-linux-armv7` | <https://tlsfront-mirror-0z6gix-preview.freebuff.site/dfclient-linux-armv7> | `1692b353fbed9f721b899eb762158b381be69d5026d782db4d225d71808b6c5e` |
| `dfclient-linux-amd64` | <https://tlsfront-mirror-0z6gix-preview.freebuff.site/dfclient-linux-amd64> | `0c6291bac178f4e0c563f0baf77ea7b333756d63aa1ee9113ffc62e44d849ba1` |
| `dfclient-windows-amd64.exe` | <https://tlsfront-mirror-0z6gix-preview.freebuff.site/dfclient-windows-amd64.exe> | `6211127f426504d24283190c910f6a2dd2a3cb338ed941ae7c96375a268145c1` |
| `SHA256SUMS` | <https://tlsfront-mirror-0z6gix-preview.freebuff.site/SHA256SUMS> | — |
| `README.md` | <https://tlsfront-mirror-0z6gix-preview.freebuff.site/README.md> | — |

Verifica siempre la suma antes de ejecutar:

```bash
sha256sum dfclient        # en Termux
certutil -hashfile dfclient-windows-amd64.exe SHA256   # en Windows
```

## 4. Arrancar el servidor en el VPS (Ubuntu 24.04)

Los puertos 80 y 443 están ocupados por tu proxy: usa **4443**.

```bash
# 1) desde tu equipo, copia el binario
scp dist/dfserver-linux-amd64 USUARIO@185.93.69.221:/tmp/dfserver

# 2) en el VPS
ssh USUARIO@185.93.69.221
sudo install -m 755 /tmp/dfserver /usr/local/bin/dfserver
sudo ufw allow 4443/tcp          # solo si tienes ufw activo
dfserver -listen :4443
```

Salida esperada:

```
dfserver ... certificado autofirmado generado en memoria (CN=cubaeduca.cu)
dfserver ... escuchando en :4443 (TLS, alpn=h2,http/1.1)
dfserver ... conn ip=190.x.x.x sni="cubaeduca.cu" alpn="h2" tls=TLS 1.3 cifrado=TLS_AES_128_GCM_SHA256
```

Si cierras la sesión SSH el servidor se detiene. Para dejarlo corriendo:

```bash
nohup dfserver -listen :4443 > dfserver.log 2>&1 &
tail -f dfserver.log
```

Con tu propio certificado: `dfserver -listen :4443 -cert fullchain.pem -key privkey.pem`.
El certificado no se valida en el cliente (`-insecure`), así que el autofirmado sirve.

Comprueba desde fuera que el puerto está abierto:

```bash
curl -k -sv https://185.93.69.221:4443/ --connect-timeout 5   # debe fallar en el handshake HTTP, no en TCP
```

## 5. Termux (Android arm64): primera prueba

```bash
pkg update -y
pkg install -y curl coreutils

cd ~
curl -fL -o dfclient https://tlsfront-mirror-0z6gix-preview.freebuff.site/dfclient-linux-arm64
chmod +x dfclient
sha256sum dfclient      # debe dar 5130f4bcec93cb2f3497e94858ba9c4b1567a3e1e8270be179838c78aea28c54
```

**Antes de conectar:** apaga el WiFi (datos móviles encendidos) y anota el saldo
de megas (app Mi Cuba o el USSD que uses). Sin ese dato la prueba no vale.

Primera prueba (SNI por defecto, sin ALPN). El servidor nuevo no hace falta para
esta prueba: v0.2.0 habla con el `dfserver` v0.1.0 que ya tienes:

```bash
./dfclient -dial 185.93.69.221:4443
./dfclient -dial 185.93.69.221:4443 -conns 3   # ¿línea o una sola conexión?
```

Prueba de control y variantes:

```bash
./dfclient -dial 185.93.69.221:4443 -sni ""            # sin SNI: si esto falla y el anterior pasa, el DPI mira el SNI
./dfclient -dial 185.93.69.221:4443 -alpn h2           # parece HTTP/2
./dfclient -dial 185.93.69.221:4443 -tls12             # fuerza TLS 1.2
./dfclient -dial 185.93.69.221:4443 -host otro.dominio # anuncia otro Host (fase 2)
./dfclient -dial 185.93.69.221:4443 -json | tee r1.json
```

Opciones de `dfclient`:

| Flag | Defecto | Qué hace |
|---|---|---|
| `-dial` | (obligatorio) | `IP:puerto` del servidor |
| `-sni` | `cubaeduca.cu` | SNI del ClientHello; `-sni ""` no envía SNI |
| `-alpn` | vacío | `h2`, `http/1.1`, `h2,http/1.1` o vacío |
| `-tls12` | `false` | fuerza TLS 1.2 |
| `-insecure` | `true` | no valida el certificado (pon `-insecure=false` para validarlo) |
| `-host` | vacío | Host a anunciar (prueba de domain fronting) |
| `-timeout` | `10s` | máximo del dial y de cada ping |
| `-handshake` | `15s` | máximo del handshake TLS |
| `-pings` | `10` | número de pings por conexión |
| `-bytes` | `10485760` | bytes de relleno de la prueba de velocidad |
| `-dur` | `40s` | duración total de la prueba de velocidad |
| `-idle` | `8s` | corta la prueba si no llega ni un byte en ese tiempo |
| `-conns` | `1` | conexiones TLS en paralelo que suman bytes |
| `-json` | `false` | resumen en JSON para pegar |

El resultado de `len` trae `stop` con el motivo de parada:

| `stop` | Significado | ¿Error? |
|---|---|---|
| `complete` | llegaron todos los bytes pedidos | no |
| `dur` | se acabó `-dur`; la línea iba lenta | no, es el reloj del cliente |
| `idle` | `-idle` segundos sin un solo byte | sí, la línea se paró |
| `error` | fallo real de red (incluye `i/o timeout` a mitad) | sí |

Con `-conns 3` verás una línea `total`. Si el total sube pero cada conexión
sigue lenta, el límite es de la línea. Si el total es igual que con una conexión,
el servidor o el operador limita por flujo.

Cómo leer el resultado:

- **timeout en el handshake** → el operador cortó la conexión; el camuflaje no pasó.
- **handshake ok pero ping falla** → el TLS pasa, el DPI corta después; prueba `-alpn h2`.
- **ping y `len` ok** → el tráfico pasa. Falta lo importante: mira el saldo.
- **saldo sin cambios** en una prueba de 10 MB → el operador trata el tráfico como
  zero-rated en ese momento. Repite a distintas horas y con datos móviles recién
  activados antes de creerlo.
- **saldo baja** → el operador cobra por IP de destino (o por puerto), no por el
  nombre que anuncias. Ese es el resultado negativo más probable.

## 6. Tabla de resultados

Copia esta tabla y rellena una fila por prueba. Una prueba = un comando completo.

| # | Fecha/hora | SNI | ALPN | TLS | Host | Ping min/med/max (ms) | Velocidad (MiB/s) | Saldo antes → después (MB) | ¿Bajó el saldo? | Errores |
|---|---|---|---|---|---|---|---|---|---|---|
| 1 | | `cubaeduca.cu` | vacío | 1.3 | — | / / | | → | sí / no / igual | |
| 2 | | vacío | vacío | 1.3 | — | / / | | → | sí / no / igual | |
| 3 | | `cubaeduca.cu` | `h2` | 1.3 | — | / / | | → | sí / no / igual | |
| 4 | | `cubaeduca.cu` | `h2` | 1.2 | — | / / | | → | sí / no / igual | |
| 5 | | `cubaeduca.cu` | `h2` | 1.3 | `otro.dominio` | / / | | → | sí / no / igual | |

