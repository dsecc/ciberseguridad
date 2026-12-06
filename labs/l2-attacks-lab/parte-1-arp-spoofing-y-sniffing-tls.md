# Parte 1 — ARP Spoofing y sniffing de credenciales (pfSense)

> Laboratorio propio de ataques de Capa 2, sobre una red previamente reforzada (segmentada en LAN / DMZ / Bastión detrás de pfSense). Esta es la primera parte de una kill chain de movimiento lateral; la Parte 2 (pivoteo hacia la DMZ) se documentará más adelante.

![Kill chain - visión general](images/00-kill-chain-overview.png)

## Foothold

Comenzamos con **foothold** dentro de Empleado 1, asumiendo que un intruso entró mediante phishing o algún sistema vulnerado, logrando quedar dentro de la red interna — aunque sea con una máquina de bajos privilegios.

## Reconocimiento

Usamos `bettercap` (o `nmap`) para escanear nuestro segmento de red.

![Reconocimiento con bettercap](images/01-recon-bettercap.png)

Detectamos dos dispositivos en el segmento:

```
endpoint 10.0.10.1 detected as bc:24:11:d6:24:db.    -> Gateway
endpoint 10.0.10.100 (DESKTOP-lskj) detected as 9c:6b:00:18:ce:2d.  -> PC admin
```

Estas son las máquinas que vamos a spoofear.

> **Nota:** `bettercap` dio un error que no llegué a identificar bien y no mentía correctamente a la red (el log decía que enviaba los paquetes ARP falsos, pero capturando el tráfico con `tcpdump` nunca aparecían). Terminé haciéndolo "a mano" con `arpspoof` (del paquete `dsniff`), que sí funcionó de forma confiable.

## ARP Spoofing con `arpspoof`

Usamos dos shells dentro de Empleado 1 (una por cada dirección del engaño, para full-duplex).

### Shell 1 — le mentimos al admin

Le decimos al admin que el gateway está en nuestra MAC.

![Shell 1 - mintiéndole al admin](images/02-shell1-mentira-admin.png)

```
arpspoof -i <interfaz> -t <a_quién_se_la_mandamos> <IP_que_decimos_ser>
```

1. `arpspoof -i eth0` — arrancamos arpspoof usando la interfaz `eth0` de Empleado 1.
2. `-t` — define a quién le mandamos la mentira. En este caso, `Admin: 10.0.10.100`.
3. `10.0.10.1` — la identidad que falsificamos (el gateway).

### Shell 2 — le mentimos al gateway

![Shell 2 - mintiéndole al gateway](images/03-shell2-mentira-gateway.png)

Es el mismo comando, pero invirtiendo el orden de las IPs: ahora le mentimos al gateway, haciéndonos pasar por el admin.

### Comprobación 1 — tráfico ARP en vivo

Desde una cuarta terminal en Empleado 1, sniffeamos con `tshark` para comprobar que el engaño funciona de verdad:

```
tshark -i eth0 -f arp -T fields -e frame.time_relative -e eth.src -e eth.dst -e arp.opcode -e arp.src.proto_ipv4 -e arp.src.hw_mac -E header=y -E separator=$'\t'
```

Esto abre tshark en terminal, ordenando la salida en columnas para que sea más legible: `time | eth.src | eth.dst | arp.opcode | arp.src.proto_ipv4 | arp.src.hw_mac`.

![Verificación con tshark](images/04-verificacion-tshark.png)

Podemos ver que:
- `d3` (Empleado 1) le dice a `2d` (admin), con `arp.opcode = 2` (reply), que `.1` (gateway) está en sí mismo (`d3`).
- `d3` le dice a `db` (gateway), con `arp.opcode = 2`, que `.100` (admin) está en sí mismo (`d3`).

### Comprobación 2 — desde la PC admin

![Verificación desde la PC admin](images/05-verificacion-admin-pc.png)

Las IPs del gateway y del admin, vistas desde la propia PC del admin, ahora resuelven a la misma MAC (la de Empleado 1) — confirmando que el envenenamiento ARP está activo en ambas direcciones.

## Interceptación TLS y sniffing de credenciales

Con el posicionamiento (MITM) ya logrado, interceptamos el tráfico HTTPS (puerto 443) que genera el admin — en particular, su acceso al panel de pfSense — descifrándolo y volviéndolo a cifrar con nuestro propio certificado. Esto nos deja ver las peticiones en texto plano.

### 1. Regla de iptables

```
iptables -t nat -A PREROUTING -i eth0 -p tcp --dport 443 -j REDIRECT --to-port 8080
```

Cualquier paquete TCP que entre por la interfaz `eth0` con destino al puerto 443 (HTTPS) se redirige, antes de que el kernel decida qué hacer con él, hacia el puerto 8080 local — en vez de dejarlo seguir camino hacia su destino original.

### 2. mitmproxy

```
mitmproxy --mode transparent -p 8080 --ssl-insecure
```

Iniciamos mitmproxy en modo transparente, escuchando en el puerto 8080, con la validación de certificado deshabilitada (`--ssl-insecure`) — esto nos permite usar nuestro propio certificado autofirmado sin que mitmproxy rechace la conexión contra el servidor real (que también usa un certificado autofirmado).

En algún momento, el administrador entra y pone sus credenciales en el panel de login de pfSense. Gracias al proxy y a nuestro posicionamiento, desciframos y volvemos a cifrar ese tráfico HTTPS sin que la víctima lo note.

![Flujo de peticiones en mitmproxy](images/06-mitmproxy-flujo.png)

Entrando a la petición `POST` enviada hacia la raíz, encontramos:

![Credenciales en texto plano](images/07-credenciales-texto-plano.png)

Credenciales en texto plano que deberían haber viajado cifradas.

## Aclaraciones

**1. El admin ve una advertencia en su navegador**

![Advertencia de certificado](images/08-advertencia-certificado.png)

El navegador le avisa que el certificado es autofirmado, o que al menos no lo reconoce.

El problema es que esta advertencia aparece tanto con certificados autofirmados como con HTTP plano — ambos muy comunes en aplicaciones web internas, y aún más hoy con tantas soluciones "vibecodeadas" subidas sin aplicar los debidos controles de seguridad.

Un empleado que no pertenece a IT, pero que usa este tipo de herramientas internas a diario, fácilmente pasa por alto esta clase de advertencias — se vuelven "ruido normal" en entornos internos y autogestionados.

---

*Próximos pasos: Parte 2 — pivoteo hacia la DMZ usando las credenciales/accesos obtenidos acá.*
