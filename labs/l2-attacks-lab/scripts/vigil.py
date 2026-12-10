#!/usr/bin/env python3
from scapy.all import *
import argparse

p = argparse.ArgumentParser()
p.add_argument("-i", "--iface", default="eth0")
p.add_argument("-s", "--server", default="10.0.10.1")
p.add_argument("-m", "--mac", required=True)
a = p.parse_args()

iface = a.iface
server_ip = a.server
victima_mac = a.mac.lower()

def es_del_server(pkt, xid, tipo):
    return (pkt.haslayer(DHCP) and pkt[BOOTP].xid == xid
            and pkt[DHCP].options[0][1] == tipo
            and pkt.haslayer(IP) and pkt[IP].src == server_ip)

print(f"[*] Vigilando DISCOVER de {victima_mac}...")
while True:
    pkt = sniff(iface=iface, timeout=5, filter="udp and (port 67 or port 68)",
                lfilter=lambda p: p.haslayer(DHCP) and p[Ether].src == victima_mac
                and p[DHCP].options[0][1] == 1, count=1)
    if not pkt:
        continue
    xid = pkt[0][BOOTP].xid
    print(f"[!] DISCOVER (xid={xid:#x})")
    offer = sniff(iface=iface, timeout=3, filter="udp and (port 67 or port 68)",
                  lfilter=lambda p: es_del_server(p, xid, 2), count=1)
    if offer:
        print("[-] el server real le ofrecio IP")
    else:
        print("[+] sin oferta del pool real")
