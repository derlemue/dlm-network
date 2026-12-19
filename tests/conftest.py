"""Pytest-Fixtures: Synthetische Scapy-PCAPs für reproduzierbare CTF-Networking-Tests."""

from __future__ import annotations

import base64
from pathlib import Path

import pytest
from scapy.all import (  # type: ignore[import-untyped]
    ARP,
    BOOTP,
    DHCP,
    DNS,
    DNSQR,
    Dot1Q,
    Ether,
    ICMP,
    IP,
    Raw,
    TCP,
    UDP,
    wrpcap,
)


@pytest.fixture
def dhcp_pcap(tmp_path: Path) -> Path:
    """Erzeugt ein DHCP-ACK-PCAP mit Option 82 (ASCII TLV), 114 (Captive Portal), 121 (Static Route) und 224."""
    opt82_circuit = b"sw-ctf-01|Gi1/0/2"
    opt82_remote = b"aa:ac:00:00:01:03"
    opt82_raw = (
        bytes([1, len(opt82_circuit)]) + opt82_circuit + bytes([2, len(opt82_remote)]) + opt82_remote
    )
    # RFC 3442 Option 121: 10.99.0.0/16 via 100.87.255.254
    opt121_raw = bytes([16, 10, 99, 100, 87, 255, 254])

    pkt = (
        Ether(src="aa:bb:cc:dd:ee:01", dst="ff:ff:ff:ff:ff:ff")
        / IP(src="100.87.255.254", dst="255.255.255.255")
        / UDP(sport=67, dport=68)
        / BOOTP(op=2, yiaddr="100.87.104.60", siaddr="192.0.2.1")
        / DHCP(
            options=[
                ("message-type", "ack"),
                ("subnet_mask", "255.252.0.0"),
                ("router", "100.87.255.254"),
                ("name_server", "10.175.179.132"),
                ("domain", b"ctf.internal"),
                ("server_id", "192.0.2.1"),
                (82, opt82_raw),
                (114, b"https://portal.ctf.internal/api"),
                (121, opt121_raw),
                (224, b"CTF{dhcp_private_opt224}"),
                "end",
            ]
        )
    )
    out = tmp_path / "dhcp_test.pcapng"
    wrpcap(str(out), [pkt])
    return out


@pytest.fixture
def ctf_mega_pcap(tmp_path: Path) -> Path:
    """Erzeugt ein kompaktes CTF-PCAP mit allen relevanten Netzwerk-Forensik-Szenarien."""
    pkts = []

    # 1. ARP-Spoofing-Konflikt: 10.10.0.1 wird von zwei unterschiedlichen MACs beansprucht
    pkts.append(
        Ether(src="00:11:22:33:44:55", dst="ff:ff:ff:ff:ff:ff")
        / ARP(op=2, psrc="10.10.0.1", hwsrc="00:11:22:33:44:55", pdst="10.10.0.10", hwdst="ff:ff:ff:ff:ff:ff")
    )
    pkts.append(
        Ether(src="de:ad:be:ef:00:01", dst="ff:ff:ff:ff:ff:ff")
        / ARP(op=2, psrc="10.10.0.1", hwsrc="de:ad:be:ef:00:01", pdst="10.10.0.10", hwdst="ff:ff:ff:ff:ff:ff")
    )

    # 2. HTTP-Session mit Basic-Auth, Flag im Body, Base64-Flag im Header & exportierbarem Datei-Objekt
    b64_cred = base64.b64encode(b"ctfadmin:SuperSecret123").decode("ascii")
    b64_flag = base64.b64encode(b"CTF{base64_header_flag}").decode("ascii")
    http_req = (
        f"GET /secret.txt HTTP/1.1\r\n"
        f"Host: web.ctf.local\r\n"
        f"Authorization: Basic {b64_cred}\r\n"
        f"X-Hint: {b64_flag}\r\n"
        f"User-Agent: kbo-test-agent\r\n\r\n"
    ).encode("ascii")
    http_body = b"Download OK: flag{http_export_body_ok}\n"
    http_resp = (
        f"HTTP/1.1 200 OK\r\n"
        f"Server: ctf-httpd/1.0\r\n"
        f"Content-Type: text/plain\r\n"
        f"Content-Length: {len(http_body)}\r\n\r\n"
    ).encode("ascii") + http_body

    # Vollständiger TCP-Handshake + HTTP Request/Response (damit tshark --export-objects http greift)
    c_ip, s_ip = "10.10.0.10", "10.10.0.20"
    c_mac, s_mac = "02:00:00:00:00:10", "02:00:00:00:00:20"
    sport, dport = 44444, 80
    pkts.append(Ether(src=c_mac, dst=s_mac) / IP(src=c_ip, dst=s_ip) / TCP(sport=sport, dport=dport, flags="S", seq=100))
    pkts.append(Ether(src=s_mac, dst=c_mac) / IP(src=s_ip, dst=c_ip) / TCP(sport=dport, dport=sport, flags="SA", seq=200, ack=101))
    pkts.append(Ether(src=c_mac, dst=s_mac) / IP(src=c_ip, dst=s_ip) / TCP(sport=sport, dport=dport, flags="A", seq=101, ack=201))
    pkts.append(Ether(src=c_mac, dst=s_mac) / IP(src=c_ip, dst=s_ip) / TCP(sport=sport, dport=dport, flags="PA", seq=101, ack=201) / Raw(load=http_req))
    pkts.append(Ether(src=s_mac, dst=c_mac) / IP(src=s_ip, dst=c_ip) / TCP(sport=dport, dport=sport, flags="PA", seq=201, ack=101 + len(http_req)) / Raw(load=http_resp))
    pkts.append(Ether(src=s_mac, dst=c_mac) / IP(src=s_ip, dst=c_ip) / TCP(sport=dport, dport=sport, flags="FA", seq=201 + len(http_resp), ack=101 + len(http_req)))
    pkts.append(Ether(src=c_mac, dst=s_mac) / IP(src=c_ip, dst=s_ip) / TCP(sport=sport, dport=dport, flags="FA", seq=101 + len(http_req), ack=202 + len(http_resp)))

    # 3. SSDP M-SEARCH (darf NICHT in http_metadata erscheinen!)
    ssdp_payload = (
        b"M-SEARCH * HTTP/1.1\r\n"
        b"HOST: 239.255.255.250:1900\r\n"
        b"MAN: \"ssdp:discover\"\r\n"
        b"ST: ssdp:all\r\n\r\n"
    )
    pkts.append(
        Ether(src=c_mac, dst="01:00:5e:7f:ff:fa")
        / IP(src=c_ip, dst="239.255.255.250")
        / UDP(sport=50000, dport=1900)
        / Raw(load=ssdp_payload)
    )

    # 4. FTP USER/PASS
    pkts.append(
        Ether(src=c_mac, dst=s_mac)
        / IP(src=c_ip, dst=s_ip)
        / TCP(sport=45001, dport=21, flags="PA", seq=10, ack=10)
        / Raw(load=b"USER ftpuser\r\n")
    )
    pkts.append(
        Ether(src=c_mac, dst=s_mac)
        / IP(src=c_ip, dst=s_ip)
        / TCP(sport=45001, dport=21, flags="PA", seq=24, ack=10)
        / Raw(load=b"PASS ftppass99\r\n")
    )

    # 5. DNS-Hex-Exfiltration: "CTF{dns_exfil_ok}" in 3 Chunks
    exfil_hex = b"CTF{dns_exfil_ok}".hex()
    chunks = [exfil_hex[i : i + 12] for i in range(0, len(exfil_hex), 12)]
    for idx, ch in enumerate(chunks):
        pkts.append(
            Ether(src=c_mac, dst=s_mac)
            / IP(src=c_ip, dst="10.10.0.53")
            / UDP(sport=51000 + idx, dport=53)
            / DNS(rd=1, qd=DNSQR(qname=f"{ch}.exfil.evil"))
        )

    # 6. ICMP Covert Channel: "CTF{icmp_covert_ok}" in 2 Echo Requests
    for idx, part in enumerate([b"CTF{icmp_", b"covert_ok}"]):
        pkts.append(
            Ether(src=c_mac, dst=s_mac)
            / IP(src=c_ip, dst="10.10.0.99")
            / ICMP(type=8, id=0x1337, seq=idx + 1)
            / Raw(load=part)
        )

    # 7. 802.1Q VLAN (ID 42) + QinQ (IDs 100 / 200)
    pkts.append(
        Ether(src="02:aa:bb:cc:00:42", dst="ff:ff:ff:ff:ff:ff")
        / Dot1Q(vlan=42)
        / IP(src="10.42.0.5", dst="10.42.0.1")
        / ICMP(type=8)
    )
    pkts.append(
        Ether(src="02:aa:bb:cc:01:00", dst="ff:ff:ff:ff:ff:ff")
        / Dot1Q(vlan=100)
        / Dot1Q(vlan=200)
        / IP(src="10.200.0.5", dst="10.200.0.1")
        / ICMP(type=8)
    )

    out = tmp_path / "ctf_mega.pcapng"
    wrpcap(str(out), pkts)
    return out
