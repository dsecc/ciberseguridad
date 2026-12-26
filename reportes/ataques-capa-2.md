# Ataques de capa 2 en una red con pfSense

Diciembre 2026. Red propia, armada para practicar.

## Resumen

Desde la PC de un empleado pude ponerme en el medio de la conexión del admin y ver su usuario y contraseña de pfSense. Lo logré de dos formas: con ARP y con DHCP.

El firewall separaba bien las redes, pero no controla lo que pasa entre equipos de la misma red.

## Punto de partida

Ya tenía root en la PC de un empleado, en la misma red que el admin. No probé cómo se llega hasta ahí.

## Qué encontré

**1. Cualquier equipo puede hacerse pasar por el gateway**

Con ARP falso, el tráfico del admin pasó por mi máquina.

**2. Cualquier equipo puede repartir IPs**

Agoté las IPs del DHCP real y puse uno falso. La víctima terminó usando mi máquina como gateway.

**3. El certificado del panel no es de confianza**

El navegador siempre muestra una advertencia, así que el admin se acostumbra a aceptarla. Por eso el ataque pasa desapercibido.

**4. El panel usa la contraseña de fábrica**

Es `admin` / `pfsense`. Se puede entrar sin hacer ningún ataque.

**5. Se llega al panel desde la red de empleados**

No hace falta que un empleado común pueda abrirlo.

## Cómo se arregla

1. Cambiar la contraseña de pfSense.
2. Permitir el panel solo desde una red de administración.
3. Ponerle un certificado en el que confíen los equipos.
4. Activar DHCP snooping en el switch, para frenar los DHCP falsos.
5. Activar Dynamic ARP Inspection, para frenar el ARP falso.
6. Limitar cuántas MAC puede usar cada puerto.

Los puntos 4 a 6 necesitan un switch que los soporte. Todavía no probé estos arreglos.

## Pruebas

- [Parte 1: ARP spoofing](../labs/l2-attacks-lab/parte-1-arp-spoofing-y-sniffing-tls.md)
- [Parte 3: DHCP falso](../labs/l2-attacks-lab/parte-3-dhcp-rogue-sin-arp.md). Acá el login lo hice con un script, no con una persona en el navegador.
