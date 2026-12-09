# Fase 2 — Domain fronting (solo diseño, sin implementar)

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
