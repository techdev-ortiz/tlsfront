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
| `dfclient` | linux/arm64, linux/armv7, linux/amd64, windows/amd64 | Abre TLS con `-sni` (defecto `cubaeduca.cu`), sin validar el certificado. Hace 10 pings (min/medio/max) y luego pide 10 MB durante 10 s midiendo velocidad. |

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

Versión **v0.1.0**. Espejo público: <https://tlsfront-mirror-0z6gix-preview.freebuff.site/>
Código fuente: <https://github.com/techdev-ortiz/tlsfront>

| Archivo | URL (espejo) | SHA-256 |
|---|---|---|
| `dfserver-linux-amd64` | <https://tlsfront-mirror-0z6gix-preview.freebuff.site/dfserver-linux-amd64> | `f54ef7c851e6cd7d0d43b83d5b748019fc45d5bf125460388fb7f13122faf99a` |
| `dfserver-linux-arm64` | <https://tlsfront-mirror-0z6gix-preview.freebuff.site/dfserver-linux-arm64> | `33b49d9d3cf0a4f15a6a367af963c7bc7bec8b88f825f7985a380e0042ee07d3` |
| `dfclient-linux-arm64` | <https://tlsfront-mirror-0z6gix-preview.freebuff.site/dfclient-linux-arm64> | `07b7235f64b6e7f0eb1254acb3d0af1632029129b1b3840de32fa2ac86d7b3b5` |
| `dfclient-linux-armv7` | <https://tlsfront-mirror-0z6gix-preview.freebuff.site/dfclient-linux-armv7> | `ceb92fa034839bafc75e1269727efac4d9916866b3ac688416b1a10b7a23fcef` |
| `dfclient-linux-amd64` | <https://tlsfront-mirror-0z6gix-preview.freebuff.site/dfclient-linux-amd64> | `770191b8953b4fc1c9f3024ed73140a58fc2582252cc7e1b460fa41daf483b4f` |
| `dfclient-windows-amd64.exe` | <https://tlsfront-mirror-0z6gix-preview.freebuff.site/dfclient-windows-amd64.exe> | `a5061dc158cbf96186c7c33674edf93b179fbc939045fced9574ad7c12b0987b` |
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
sha256sum dfclient      # debe dar 07b7235f64b6e7f0eb1254acb3d0af1632029129b1b3840de32fa2ac86d7b3b5
```

**Antes de conectar:** apaga el WiFi (datos móviles encendidos) y anota el saldo
de megas (app Mi Cuba o el USSD que uses). Sin ese dato la prueba no vale.

Primera prueba (SNI por defecto, sin ALPN):

```bash
./dfclient -dial 185.93.69.221:4443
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
| `-timeout` | `10s` | máximo por operación |
| `-pings` | `10` | número de pings |
| `-bytes` | `10485760` | bytes de relleno de la prueba de velocidad |
| `-dur` | `10s` | duración máxima de la prueba de velocidad |
| `-json` | `false` | resumen en JSON para pegar |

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

Reglas para que la tabla sirva:

1. Anota el saldo inmediatamente antes e inmediatamente después de cada prueba.
2. Espera 1–2 minutos tras cerrar la conexión: el operador puede facturar con retraso.
3. No mezcles WiFi con datos móviles.
4. Repite cada fila 3 veces y quédate con la mediana.
5. Guarda el JSON (`-json | tee pruebaN.json`): tiene el detalle exacto.

## 7. Fase 2 — Domain fronting (solo diseño, sin implementar)

Idea: el ClientHello lleva el SNI de un dominio del CDN (permitido por el
operador); dentro del TLS, la petición HTTP lleva `Host`/`:authority` de nuestro
propio dominio. El CDN termina el TLS y enruta por Host, así que el operador solo
ve el nombre del CDN.

### Qué se necesita

1. **Un CDN que enrute por Host y no por SNI**, y que acepte un Host que no esté
   en su configuración. Es la condición que casi nunca se cumple.
2. **Nuestro dominio detrás de ese CDN**, con certificado válido para nuestro
   dominio emitido por el CDN, y un origen (nuestro VPS) configurado.
3. **Que el CDN hable HTTP/2 (o WebSocket) hasta el origen** y permita cuerpos
   bidireccionales y conexiones largas. Sin eso no hay túnel, solo peticiones.
4. **Un servidor que hable HTTP/2 o WebSocket**: el protocolo binario de la Fase 1
   no pasa por un CDN. Habría que envolver los mismos frames dentro de un stream
   HTTP/2 o de un WebSocket (Fase 3, no implementada).
5. **Que el operador zero-ratee la IP del CDN** y no la IP de `cubaeduca.cu`.
   Este es el punto que ninguna configuración del cliente arregla.

### Por qué puede no funcionar

- **Host ≠ SNI**: muchos CDN responden `421 Misdirected Request` o `403` y cierran.
  Cloudflare, Fastly y Google han ido cerrando esta vía.
- **Cobro por IP, no por nombre**: si `cubaeduca.cu` está zero-rated por un rango
  de IPs concretas, el tráfico hacia el CDN (otra IP) se cobra. El SNI no engaña a
  la facturación.
- **Puerto**: el zero-rating suele estar atado a 80/443. El puerto 4443 de este
  proyecto casi seguro no entra. En fronting usarías el 443 del CDN, no el tuyo.
- **Inspección del Host**: el DPI puede leer `:authority` en HTTP/2 (las cabeceras
  van comprimidas con HPACK, pero no cifradas) y ver nuestro dominio.
- **TLS 1.3 sin ECH**: el SNI sigue en claro. Sin Encrypted Client Hello, el
  operador ve el nombre del CDN, que es justo lo que queremos; pero si además
  inspecciona el Host, ve la verdad.
- **Listas blancas**: el operador puede permitir solo unos pocos dominios y sus
  IPs exactas, con lo que el CDN elegido tampoco pasa.

### Cómo se mediría (cuando se implemente)

Mismo cliente, pero enviando una petición HTTP/2 real con `:authority` de nuestro
dominio, `:method POST`, `content-type application/octet-stream` y los frames de
la Fase 1 en el cuerpo. Se compara: (a) handshake ok, (b) respuesta del CDN
(200/421/403), (c) saldo antes/después. Sin (c) la prueba no dice nada.

## 8. Límites conocidos

- Certificado autofirmado en memoria: cada arranque genera uno nuevo; no se
  guarda en disco. No hay validación en el cliente por defecto (`-insecure`).
- El servidor no multiplexa ni reintenta; una conexión por prueba.
- 10 MB por prueba: cuidado con planes limitados.
- El `len` del servidor puede llenar el buffer del kernel antes de que el cliente
  termine de leer; la velocidad medida es la del cliente, que es la que importa.
- Los logs van a stdout; no se guardan en disco.

## 9. Estructura

```
cmd/dfserver/            servidor TLS de pruebas
cmd/dfclient/            cliente de medición
internal/tlsfront/       framing, configuración TLS, certificado autofirmado
  frame.go               protocolo (tipo + longitud + cuerpo)
  tlsconfig.go           ClientHello: SNI, ALPN, TLS 1.2
  selfcert.go            certificado autofirmado
  session.go             ping y transferencia
  *_test.go              tests del framing y del ClientHello
Makefile                 compilación cruzada + tests + sha256
```
