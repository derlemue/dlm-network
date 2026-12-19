"""Deep Active Recon Module für dlm-network v5 (Profil `ctf-active` in autorisierten Laboren).

Enthält rein diagnostische / Read-only-Recon-Probes (kein Exploit, kein Brute-Force):
1. Port-unabhängiges Service-Fingerprinting (SSH KEXINIT, SMBv2 Negotiate, MySQL, Redis,
   Memcached, SMTP EHLO/STARTTLS, FTP SYST/FEAT, HTTP/Docker/K8s)
2. TLS- & STARTTLS-Krypto-Audit (Versionen 1.0–1.3, ALPN, Zertifikatskette, STARTTLS)
3. SNMP Read-only MIB-Triage (`system`, `ifDescr`, `ipAddrTable`, `ipRouteTable`)
4. UPnP-XML-Device-Description-Fetch (aus SSDP-`LOCATION`-URLs)
5. Aktives Einzelpaket-Multicast-Discovery (mDNS-Browse, SSDP M-SEARCH) & schonender ARP-Sweep (<= /24)
6. DNSSEC (`DNSKEY`/`DS`/`NSEC`) & Split-Horizon-DNS-Prüfung
"""

from __future__ import annotations

import http.client
import ipaddress
import re
import shutil
import socket
import struct
import subprocess
import time
import xml.etree.ElementTree as ET
from typing import Any, Optional
from urllib.parse import urlparse

from dlm_network.utils import is_local_or_cgnat_ipv4

SMB2_DIALECT_MAP = {
    0x0202: "SMB 2.0.2",
    0x0210: "SMB 2.1",
    0x0300: "SMB 3.0",
    0x0302: "SMB 3.0.2",
    0x0311: "SMB 3.1.1",
}


def _read_ssh_name_list(buf: bytes, offset: int) -> tuple[list[str], int]:
    if offset + 4 > len(buf):
        return [], offset
    length = struct.unpack_from("!I", buf, offset)[0]
    offset += 4
    if offset + length > len(buf):
        return [], len(buf)
    raw = buf[offset : offset + length].decode("ascii", errors="replace")
    return [x for x in raw.split(",") if x], offset + length


def probe_ssh_kexinit(host: str, port: int, timeout: float = 2.5) -> dict[str, Any]:
    """Liest SSH-Banner & SSH_MSG_KEXINIT (KEX, Hostkey-Algos, Ciphers, MACs) ohne Login aus."""
    res: dict[str, Any] = {"ip": host, "port": port, "detected": False, "banner": ""}
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        sock.connect((host, port))
        banner_raw = b""
        while b"\n" not in banner_raw and len(banner_raw) < 512:
            chunk = sock.recv(256)
            if not chunk:
                break
            banner_raw += chunk
        banner_line = banner_raw.splitlines()[0].decode("utf-8", errors="replace").strip() if banner_raw else ""
        if not banner_line.startswith("SSH-"):
            return res
        res["detected"] = True
        res["banner"] = banner_line

        # Client-Identifikation senden, um SSH_MSG_KEXINIT (Typ 20) vom Server zu erhalten
        sock.sendall(b"SSH-2.0-dlm_network_recon_12.0\r\n")
        # Rest nach erstem \n im Banner-Buffer ggf. schon Teil des KEXINIT-Pakets
        after_nl = banner_raw.split(b"\n", 1)[1] if b"\n" in banner_raw else b""
        buf = after_nl
        deadline = time.monotonic() + timeout
        while len(buf) < 4096 and time.monotonic() < deadline:
            try:
                chunk = sock.recv(2048)
                if not chunk:
                    break
                buf += chunk
                if len(buf) >= 6:
                    pkt_len = struct.unpack_from("!I", buf, 0)[0]
                    if len(buf) >= pkt_len + 4:
                        break
            except socket.timeout:
                break

        if len(buf) >= 22 and buf[5] == 20:  # SSH_MSG_KEXINIT
            pos = 6 + 16  # 4 len + 1 pad + 1 msg_type + 16 cookie
            kex, pos = _read_ssh_name_list(buf, pos)
            hostkeys, pos = _read_ssh_name_list(buf, pos)
            ciphers_c2s, pos = _read_ssh_name_list(buf, pos)
            _ciphers_s2c, pos = _read_ssh_name_list(buf, pos)
            macs_c2s, pos = _read_ssh_name_list(buf, pos)
            res["kex_algorithms"] = kex[:10]
            res["host_key_algorithms"] = hostkeys[:10]
            res["ciphers"] = ciphers_c2s[:10]
            res["macs"] = macs_c2s[:10]
    except OSError as exc:
        res["error"] = str(exc)[:100]
    finally:
        sock.close()
    return res


def probe_smb2_negotiate(host: str, port: int = 445, timeout: float = 2.0) -> dict[str, Any]:
    """Sendet einen standardkonformen SMB2 Negotiate Request und liest Dialect + Signing-Flags aus."""
    # Minimaler SMB2 Negotiate Protocol Request (NetBIOS Session Header + 64B SMB2 Header + 36B Negotiate Body + 4 Dialects)
    smb2_hdr = (
        b"\xfeSMB"
        + struct.pack("<HHIHHIIQIIQ", 64, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0)
        + b"\x00" * 16  # Signature
    )
    dialects = struct.pack("<4H", 0x0202, 0x0210, 0x0300, 0x0311)
    neg_body = struct.pack("<HHHHI", 36, 4, 1, 0, 0) + (b"\x00" * 16) + struct.pack("<IHHI", 0, 0, 0, 0)[:8] + dialects
    payload = smb2_hdr + neg_body
    frame = struct.pack("!I", len(payload)) + payload

    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        sock.connect((host, port))
        sock.sendall(frame)
        resp = sock.recv(512)
        if len(resp) >= 76 and resp[4:8] == b"\xfeSMB":
            sec_mode = struct.unpack_from("<H", resp, 4 + 64 + 2)[0]
            dialect = struct.unpack_from("<H", resp, 4 + 64 + 4)[0]
            return {
                "ip": host,
                "port": port,
                "detected": True,
                "dialect": SMB2_DIALECT_MAP.get(dialect, f"0x{dialect:04x}"),
                "signing_enabled": bool(sec_mode & 0x01),
                "signing_required": bool(sec_mode & 0x02),
            }
    except OSError:
        pass
    finally:
        sock.close()
    return {"ip": host, "port": port, "detected": False}


def fingerprint_tcp_service(host: str, port: int, timeout: float = 2.0) -> dict[str, Any]:
    """Port-unabhängiges Service-Fingerprinting (Mini-`-sV`): erkennt SSH, MySQL, Redis, Memcached, FTP, SMTP, HTTP, SMB."""
    info: dict[str, Any] = {"ip": host, "port": port, "detected_protocol": "unknown", "version": "", "extra": {}}

    # Spezial-Probes für 445 (SMB2)
    if port == 445:
        smb = probe_smb2_negotiate(host, port, timeout)
        if smb.get("detected"):
            return {
                "ip": host,
                "port": port,
                "detected_protocol": "smb2",
                "version": smb["dialect"],
                "extra": {"signing_enabled": smb["signing_enabled"], "signing_required": smb["signing_required"]},
            }

    # Schritt 1: Passiv lauschen, ob Server zuerst ein Banner sendet (SSH, FTP, SMTP, MySQL, POP3, IMAP, VNC)
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    initial = b""
    try:
        sock.connect((host, port))
        try:
            initial = sock.recv(1024)
        except socket.timeout:
            initial = b""
    except OSError as exc:
        info["error"] = str(exc)[:100]
        sock.close()
        return info

    if initial:
        sock.close()
        # MySQL Greeting (Byte 4 == 0x0a Protocol 10, danach nullterminierter Versionsstring)
        if len(initial) > 10 and initial[4] == 0x0A and b"\x00" in initial[5:]:
            ver = initial[5:].split(b"\x00", 1)[0].decode("ascii", errors="replace")
            info["detected_protocol"] = "mysql"
            info["version"] = ver
            return info

        txt = initial.decode("utf-8", errors="replace").strip()
        if txt.startswith("SSH-"):
            ssh_detail = probe_ssh_kexinit(host, port, timeout)
            info["detected_protocol"] = "ssh"
            info["version"] = ssh_detail.get("banner") or txt.splitlines()[0]
            info["extra"] = {k: v for k, v in ssh_detail.items() if k in ("kex_algorithms", "host_key_algorithms", "ciphers")}
            return info
        if txt.startswith("220") and ("SMTP" in txt.upper() or "ESMTP" in txt.upper() or port in (25, 587)):
            info["detected_protocol"] = "smtp"
            info["version"] = txt.splitlines()[0][:140]
            return info
        if txt.startswith("220") and ("FTP" in txt.upper() or port == 21):
            info["detected_protocol"] = "ftp"
            info["version"] = txt.splitlines()[0][:140]
            return info
        if txt.startswith("+OK"):
            info["detected_protocol"] = "pop3"
            info["version"] = txt.splitlines()[0][:120]
            return info
        if txt.startswith("* OK"):
            info["detected_protocol"] = "imap"
            info["version"] = txt.splitlines()[0][:120]
            return info
        if txt.startswith("RFB "):
            info["detected_protocol"] = "vnc"
            info["version"] = txt.splitlines()[0][:60]
            return info
        info["detected_protocol"] = "banner-tcp"
        info["version"] = txt.splitlines()[0][:140]
        return info

    # Schritt 2: Server wartet auf Client -> gezielte Read-only-Probes (HTTP, Redis, Memcached)
    try:
        sock.sendall(b"GET / HTTP/1.0\r\nHost: localhost\r\n\r\n")
        resp = sock.recv(1024)
        sock.close()
        if resp.startswith(b"HTTP/"):
            txt = resp.decode("utf-8", errors="replace")
            m_srv = re.search(r"^Server:\s*(.+)$", txt, flags=re.IGNORECASE | re.MULTILINE)
            info["detected_protocol"] = "http"
            info["version"] = (m_srv.group(1).strip() if m_srv else txt.splitlines()[0].strip())[:140]
            return info
    except OSError:
        try:
            sock.close()
        except OSError:
            pass

    # Redis PING Probe
    for probe_name, payload, expect in [
        ("redis", b"*1\r\n$4\r\nPING\r\n", (b"+PONG", b"-NOAUTH", b"-ERR")),
        ("memcached", b"version\r\n", (b"VERSION ",)),
    ]:
        s2 = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s2.settimeout(timeout)
        try:
            s2.connect((host, port))
            s2.sendall(payload)
            r2 = s2.recv(256)
            if any(r2.startswith(e) for e in expect):
                info["detected_protocol"] = probe_name
                info["version"] = r2.decode("utf-8", errors="replace").strip()[:120]
                return info
        except OSError:
            pass
        finally:
            s2.close()

    return info


def audit_tls_and_starttls(
    host: str,
    port: int,
    starttls_proto: Optional[str] = None,
    timeout: int = 8,
) -> dict[str, Any]:
    """Prüft TLS-Versionen (1.0–1.3), ALPN, Kettenlänge und optional STARTTLS via `openssl s_client`."""
    if not shutil.which("openssl"):
        return {"ip": host, "port": port, "audited": False}

    base_cmd = ["openssl", "s_client", "-connect", f"{host}:{port}", "-servername", host, "-showcerts"]
    if starttls_proto:
        base_cmd.extend(["-starttls", starttls_proto])

    supported_versions: list[str] = []
    alpn_proto = ""
    chain_depth = 0

    for label, flag in [("TLSv1.3", "-tls1_3"), ("TLSv1.2", "-tls1_2"), ("TLSv1.1", "-tls1_1"), ("TLSv1.0", "-tls1")]:
        cmd = [*base_cmd, flag, "-alpn", "h2,http/1.1"]
        try:
            proc = subprocess.run(
                cmd,
                input="",
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=timeout,
                check=False,
            )
            if "BEGIN CERTIFICATE" in proc.stdout or f"Protocol  : {label}" in proc.stdout or f"Protocol: {label}" in proc.stdout:
                supported_versions.append(label)
                if not chain_depth:
                    chain_depth = proc.stdout.count("-----BEGIN CERTIFICATE-----")
                if not alpn_proto:
                    m_alpn = re.search(r"ALPN protocol:\s*(\S+)", proc.stdout)
                    if m_alpn:
                        alpn_proto = m_alpn.group(1)
        except (subprocess.TimeoutExpired, OSError, UnicodeError):
            continue

    weak_tls = [v for v in supported_versions if v in ("TLSv1.0", "TLSv1.1")]
    return {
        "ip": host,
        "port": port,
        "starttls": starttls_proto,
        "audited": bool(supported_versions),
        "supported_versions": supported_versions,
        "weak_versions": weak_tls,
        "alpn": alpn_proto or "none",
        "chain_depth": chain_depth,
    }


def probe_snmp_mib_triage(host: str, community: str = "public", timeout: int = 4) -> dict[str, Any]:
    """Führt bei offenem SNMP (161/udp) eine kompakte Read-only-MIB-Triage (system, interfaces, IPs, routes) durch."""
    if not shutil.which("snmpwalk"):
        return {"ip": host, "accessible": False, "reason": "snmpwalk nicht installiert"}

    oids = {
        "system": "1.3.6.1.2.1.1",
        "interfaces": "1.3.6.1.2.1.2.2.1.2",
        "ip_addresses": "1.3.6.1.2.1.4.20.1.1",
        "routes": "1.3.6.1.2.1.4.21.1.1",
    }
    data: dict[str, list[str]] = {}
    any_ok = False
    for name, oid in oids.items():
        try:
            proc = subprocess.run(
                ["snmpwalk", "-v2c", "-c", community, "-t", "1", "-r", "0", "-Oq", host, oid],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=timeout,
                check=False,
            )
            if proc.returncode == 0 and proc.stdout.strip():
                any_ok = True
                data[name] = [ln.strip()[:160] for ln in proc.stdout.splitlines()[:25] if ln.strip()]
        except subprocess.TimeoutExpired:
            continue
    return {"ip": host, "accessible": any_ok, "mibs": data}


def fetch_upnp_xml_descriptions(locations: list[dict[str, str]], timeout: float = 2.5) -> list[dict[str, Any]]:
    """Ruft SSDP-UPnP-XML-Gerätebeschreibungen (nur lokale/CGNAT-Ziele) rein lesend ab."""
    devices: list[dict[str, Any]] = []
    seen: set[str] = set()
    for loc_entry in locations[:10]:
        url = loc_entry.get("location_url", "")
        if not url or url in seen:
            continue
        parsed = urlparse(url)
        host = parsed.hostname or ""
        if not host or not is_local_or_cgnat_ipv4(host):
            continue
        seen.add(url)
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
        path = parsed.path + (f"?{parsed.query}" if parsed.query else "")
        try:
            conn = http.client.HTTPConnection(host, port, timeout=timeout)
            conn.request("GET", path or "/")
            resp = conn.getresponse()
            xml_bytes = resp.read(65536)
            conn.close()
            if resp.status != 200 or not xml_bytes:
                continue
            root = ET.fromstring(xml_bytes)

            def _find_tag(tag_name: str) -> str:
                for el in root.iter():
                    if el.tag.endswith(tag_name) and el.text:
                        return el.text.strip()[:100]
                return ""

            services = sorted({el.text.strip() for el in root.iter() if el.tag.endswith("serviceType") and el.text})[:10]
            devices.append(
                {
                    "url": url,
                    "friendly_name": _find_tag("friendlyName"),
                    "manufacturer": _find_tag("manufacturer"),
                    "model_name": _find_tag("modelName"),
                    "model_number": _find_tag("modelNumber"),
                    "services": services,
                }
            )
        except Exception:  # noqa: BLE001
            continue
    return devices


def probe_active_multicast_and_arp(
    interface: str,
    subnet_cidr: Optional[str] = None,
    timeout: float = 2.0,
) -> dict[str, Any]:
    """Aktives Einzelpaket-SSDP-M-SEARCH + schonender ARP-Sweep (strikt <= /24)."""
    ssdp_responders: list[dict[str, str]] = []
    seen_ssdp: set[tuple[str, str]] = set()
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
    sock.settimeout(timeout)
    try:
        msearch = (
            "M-SEARCH * HTTP/1.1\r\n"
            "HOST: 239.255.255.250:1900\r\n"
            'MAN: "ssdp:discover"\r\n'
            "MX: 1\r\n"
            "ST: ssdp:all\r\n\r\n"
        ).encode("ascii")
        sock.sendto(msearch, ("239.255.255.250", 1900))
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            try:
                data, (rip, _) = sock.recvfrom(2048)
                txt = data.decode("utf-8", errors="replace")
                m_loc = re.search(r"^LOCATION:\s*(.+)$", txt, flags=re.IGNORECASE | re.MULTILINE)
                m_srv = re.search(r"^SERVER:\s*(.+)$", txt, flags=re.IGNORECASE | re.MULTILINE)
                loc = m_loc.group(1).strip() if m_loc else ""
                srv = m_srv.group(1).strip() if m_srv else ""
                if (rip, loc) not in seen_ssdp:
                    seen_ssdp.add((rip, loc))
                    ssdp_responders.append({"ip": rip, "location_url": loc, "server": srv})
            except socket.timeout:
                break
    except OSError:
        pass
    finally:
        sock.close()

    arp_hosts: list[dict[str, str]] = []
    if subnet_cidr and interface:
        try:
            net = ipaddress.IPv4Network(subnet_cidr, strict=False)
            # Sicherheitsgrenze: ARP-Sweep nur auf <= /24 (max. 254 Hosts)
            if net.prefixlen >= 24:
                from scapy.all import ARP, Ether, srp  # type: ignore[import-untyped]

                ans, _ = srp(
                    Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=str(net)),
                    iface=interface,
                    timeout=2,
                    inter=0.005,
                    verbose=0,
                )
                for _, rcv in ans:
                    arp_hosts.append({"ip": str(rcv.psrc), "mac": str(rcv.hwsrc).lower()})
        except Exception:  # noqa: BLE001
            pass

    return {
        "active_ssdp_responders": ssdp_responders[:30],
        "arp_sweep_hosts": arp_hosts[:256],
    }


def probe_dnssec_and_split_horizon(
    domains: list[str],
    internal_resolvers: list[str],
    source_ip: Optional[str] = None,
    public_resolver: str = "1.1.1.1",
) -> dict[str, Any]:
    """Prüft DNSSEC-Status (`DNSKEY`/`DS`/`NSEC`) sowie Split-Horizon-DNS (intern vs. öffentlich)."""
    if not shutil.which("dig") or not domains or not internal_resolvers:
        return {"dnssec": [], "split_horizon": []}

    dnssec_out: list[dict[str, Any]] = []
    split_out: list[dict[str, Any]] = []
    resolver = internal_resolvers[0]

    def _short_dig(srv: str, dom: str, rtype: str) -> list[str]:
        cmd = ["dig", "+short", "+time=2", "+tries=1"]
        if source_ip:
            cmd.extend(["-b", source_ip])
        cmd.extend([f"@{srv}", dom, rtype])
        try:
            proc = subprocess.run(
                cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=5, check=False
            )
            if proc.returncode == 0:
                return [ln.strip() for ln in proc.stdout.splitlines() if ln.strip()]
        except subprocess.TimeoutExpired:
            pass
        return []

    for dom in domains[:5]:
        dnskey = _short_dig(resolver, dom, "DNSKEY")
        ds = _short_dig(resolver, dom, "DS")
        nsec = _short_dig(resolver, dom, "NSEC")
        dnssec_out.append(
            {
                "domain": dom,
                "signed": bool(dnskey or ds),
                "has_nsec": bool(nsec),
                "nsec_sample": nsec[:3],
            }
        )

        int_a = sorted(_short_dig(resolver, dom, "A"))
        pub_a = sorted(_short_dig(public_resolver, dom, "A"))
        if int_a and int_a != pub_a:
            split_out.append(
                {
                    "domain": dom,
                    "internal_answers": int_a,
                    "public_answers": pub_a,
                    "split_horizon_detected": True,
                }
            )

    return {"dnssec": dnssec_out, "split_horizon": split_out}


# ======================================================================
# 7. SNMPv3 EngineID Discovery (RFC 3414), Active NetBIOS NBSTAT & mDNS Browse
# ======================================================================

SNMP_ENTERPRISE_PENS: dict[int, str] = {
    9: "Cisco Systems",
    11: "Hewlett-Packard",
    42: "Oracle / Sun",
    171: "D-Link",
    311: "Microsoft",
    890: "ZyXEL",
    2021: "UCD-SNMP",
    2636: "Juniper Networks",
    6527: "Nokia / Alcatel-Lucent",
    6876: "VMware",
    8072: "Net-SNMP (Linux/BSD)",
    12356: "Fortinet",
    14988: "MikroTik",
    25461: "Palo Alto Networks",
    41112: "Ubiquiti Networks",
}


def _ber_encode_tlv(tag: int, value: bytes) -> bytes:
    n = len(value)
    if n < 0x80:
        length = bytes([n])
    elif n < 0x100:
        length = bytes([0x81, n])
    else:
        length = bytes([0x82, (n >> 8) & 0xFF, n & 0xFF])
    return bytes([tag]) + length + value


def _ber_read_tlv(buf: bytes, offset: int) -> tuple[int, bytes, int]:
    if offset + 2 > len(buf):
        raise ValueError("Truncated BER TLV")
    tag = buf[offset]
    l0 = buf[offset + 1]
    pos = offset + 2
    if l0 < 0x80:
        length = l0
    else:
        num_octets = l0 & 0x7F
        if num_octets == 0 or pos + num_octets > len(buf):
            raise ValueError("Invalid BER length")
        length = int.from_bytes(buf[pos : pos + num_octets], "big")
        pos += num_octets
    if pos + length > len(buf):
        raise ValueError("Truncated BER value")
    return tag, buf[pos : pos + length], pos + length


def build_snmpv3_discovery_packet(msg_id: int = 1) -> bytes:
    """Erstellt ein einzelnes standardkonformes RFC-3414-SNMPv3-Discovery-GetRequest-Paket."""
    ver = _ber_encode_tlv(0x02, b"\x03")  # SNMPv3
    global_data = _ber_encode_tlv(
        0x30,
        _ber_encode_tlv(0x02, msg_id.to_bytes(2, "big"))
        + _ber_encode_tlv(0x02, (65507).to_bytes(3, "big"))
        + _ber_encode_tlv(0x04, b"\x04")  # reportable, noAuthNoPriv
        + _ber_encode_tlv(0x02, b"\x03"),  # USM
    )
    usm_seq = _ber_encode_tlv(
        0x30,
        _ber_encode_tlv(0x04, b"")  # msgAuthoritativeEngineID
        + _ber_encode_tlv(0x02, b"\x00")  # EngineBoots
        + _ber_encode_tlv(0x02, b"\x00")  # EngineTime
        + _ber_encode_tlv(0x04, b"")  # UserName
        + _ber_encode_tlv(0x04, b"")  # AuthParams
        + _ber_encode_tlv(0x04, b""),  # PrivParams
    )
    sec_params = _ber_encode_tlv(0x04, usm_seq)
    get_pdu = _ber_encode_tlv(
        0xA0,
        _ber_encode_tlv(0x02, b"\x01")  # request-id
        + _ber_encode_tlv(0x02, b"\x00")  # error-status
        + _ber_encode_tlv(0x02, b"\x00")  # error-index
        + _ber_encode_tlv(0x30, b""),  # varbinds
    )
    scoped_pdu = _ber_encode_tlv(
        0x30,
        _ber_encode_tlv(0x04, b"") + _ber_encode_tlv(0x04, b"") + get_pdu,
    )
    return _ber_encode_tlv(0x30, ver + global_data + sec_params + scoped_pdu)


def parse_snmpv3_report(data: bytes) -> dict[str, Any]:
    """Dekodiert eine SNMPv3-Report-Antwort (EngineID, Enterprise PEN, EngineBoots, EngineTime, MAC)."""
    out: dict[str, Any] = {"detected": False}
    try:
        tag, body, _ = _ber_read_tlv(data, 0)
        if tag != 0x30:
            return out
        t_ver, v_ver, pos = _ber_read_tlv(body, 0)
        if t_ver != 0x02 or int.from_bytes(v_ver, "big") != 3:
            return out
        _, _, pos = _ber_read_tlv(body, pos)  # msgGlobalData
        t_sec, v_sec, _ = _ber_read_tlv(body, pos)  # msgSecurityParameters OCTET STRING
        if t_sec != 0x04:
            return out
        t_usm, v_usm, _ = _ber_read_tlv(v_sec, 0)
        if t_usm != 0x30:
            return out
        _, eng_id, u_pos = _ber_read_tlv(v_usm, 0)
        _, eng_boots_b, u_pos = _ber_read_tlv(v_usm, u_pos)
        _, eng_time_b, _ = _ber_read_tlv(v_usm, u_pos)

        if not eng_id:
            return out
        eng_boots = int.from_bytes(eng_boots_b, "big", signed=False)
        eng_time = int.from_bytes(eng_time_b, "big", signed=False)

        pen = None
        vendor = "Unknown"
        embedded_mac = ""
        if len(eng_id) >= 4:
            pen = int.from_bytes(eng_id[:4], "big") & 0x7FFFFFFF
            vendor = SNMP_ENTERPRISE_PENS.get(pen, f"PEN-{pen}")
            if (eng_id[0] & 0x80) and len(eng_id) >= 11 and eng_id[4] == 3:
                embedded_mac = ":".join(f"{b:02x}" for b in eng_id[5:11])

        out.update(
            {
                "detected": True,
                "engine_id_hex": eng_id.hex(),
                "enterprise_pen": pen,
                "vendor": vendor,
                "engine_boots": eng_boots,
                "engine_time_sec": eng_time,
                "embedded_mac": embedded_mac,
            }
        )
    except Exception:  # noqa: BLE001
        return {"detected": False}
    return out


def probe_snmpv3_engine_id(host: str, port: int = 161, timeout: float = 1.5) -> dict[str, Any]:
    """Sendet ein einzelnes RFC-3414-SNMPv3-Discovery-Paket und liest EngineID, PEN, Boots & Uptime."""
    res: dict[str, Any] = {"ip": host, "port": port, "detected": False}
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(timeout)
    try:
        sock.sendto(build_snmpv3_discovery_packet(), (host, port))
        data, _ = sock.recvfrom(2048)
        parsed = parse_snmpv3_report(data)
        res.update(parsed)
    except OSError:
        pass
    finally:
        sock.close()
    return res


def build_nbstat_query(txid: int = 0x1337) -> bytes:
    """Erstellt ein einzelnes RFC-1002-NetBIOS-Node-Status-Wildcard-Paket (`*` auf 137/udp)."""
    return (
        struct.pack("!HHHHHH", txid, 0x0000, 1, 0, 0, 0)
        + b"\x20CKAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\x00"
        + struct.pack("!HH", 0x0021, 0x0001)
    )


def parse_nbstat_response(data: bytes) -> dict[str, Any]:
    """Dekodiert eine NetBIOS-Node-Status-Antwort (Rechnername, Workgroup/Domain, Flags, MAC)."""
    if len(data) < 57:
        return {"detected": False}
    try:
        # Header (12B) + Name (variable) + Type(2) + Class(2) + TTL(4) + RDLen(2) + NumNames(1)
        pos = 12
        # Skip compressed or uncompressed RR name
        while pos < len(data):
            b = data[pos]
            if b == 0:
                pos += 1
                break
            if (b & 0xC0) == 0xC0:
                pos += 2
                break
            pos += 1 + b
        if pos + 11 > len(data):
            return {"detected": False}
        rtype, _rclass, _ttl, rdlen = struct.unpack_from("!HHIH", data, pos)
        pos += 10
        if rtype != 0x0021 or pos >= len(data):
            return {"detected": False}
        num_names = data[pos]
        pos += 1
        names: list[dict[str, Any]] = []
        hostname = ""
        workgroup = ""
        for _ in range(num_names):
            if pos + 18 > len(data):
                break
            raw_name = data[pos : pos + 15].decode("latin-1", errors="replace").strip()
            suffix = data[pos + 15]
            flags = struct.unpack_from("!H", data, pos + 16)[0]
            is_group = bool(flags & 0x8000)
            pos += 18
            names.append(
                {
                    "name": raw_name,
                    "suffix": f"0x{suffix:02x}",
                    "type": "GROUP" if is_group else "UNIQUE",
                }
            )
            if not is_group and suffix == 0x00 and not hostname:
                hostname = raw_name
            elif is_group and suffix == 0x00 and not workgroup:
                workgroup = raw_name
        mac = ""
        if pos + 6 <= len(data):
            mac = ":".join(f"{b:02x}" for b in data[pos : pos + 6])
        return {
            "detected": bool(names or mac),
            "hostname": hostname,
            "workgroup": workgroup,
            "mac": mac,
            "names": names[:20],
        }
    except Exception:  # noqa: BLE001
        return {"detected": False}


def probe_netbios_node_status(host: str, port: int = 137, timeout: float = 1.5) -> dict[str, Any]:
    """Sendet ein einzelnes NBSTAT-Wildcard-Paket an `host:137` zur NetBIOS-Host-/Domain-/MAC-Erkennung."""
    res: dict[str, Any] = {"ip": host, "port": port, "detected": False}
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(timeout)
    try:
        sock.sendto(build_nbstat_query(), (host, port))
        data, _ = sock.recvfrom(2048)
        res.update(parse_nbstat_response(data))
    except OSError:
        pass
    finally:
        sock.close()
    return res


def _read_dns_name(buf: bytes, offset: int, depth: int = 0) -> tuple[str, int]:
    if depth > 8 or offset >= len(buf):
        return "", offset
    labels: list[str] = []
    pos = offset
    jumped = False
    end_pos = offset
    while pos < len(buf):
        length = buf[pos]
        if length == 0:
            if not jumped:
                end_pos = pos + 1
            break
        if (length & 0xC0) == 0xC0 and pos + 1 < len(buf):
            ptr = ((length & 0x3F) << 8) | buf[pos + 1]
            if not jumped:
                end_pos = pos + 2
            jumped = True
            sub, _ = _read_dns_name(buf, ptr, depth + 1)
            if sub:
                labels.append(sub)
            break
        pos += 1
        labels.append(buf[pos : pos + length].decode("utf-8", errors="replace"))
        pos += length
        if not jumped:
            end_pos = pos
    return ".".join(l for l in labels if l), end_pos


def probe_active_mdns_browse(timeout: float = 1.2) -> list[dict[str, Any]]:
    """Sendet eine einzelne DNS-SD PTR-Browse-Anfrage (`_services._dns-sd._udp.local`) an 224.0.0.251:5353."""
    qname = b"".join(bytes([len(p)]) + p.encode("ascii") for p in ("_services", "_dns-sd", "_udp", "local")) + b"\x00"
    query = struct.pack("!HHHHHH", 0x0000, 0x0000, 1, 0, 0, 0) + qname + struct.pack("!HH", 12, 1)
    services: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(0.35)
    try:
        sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 1)
        sock.sendto(query, ("224.0.0.251", 5353))
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline and len(services) < 30:
            try:
                data, addr = sock.recvfrom(4096)
            except socket.timeout:
                continue
            if len(data) < 12:
                continue
            qdcount, ancount = struct.unpack_from("!HH", data, 4)
            pos = 12
            for _ in range(qdcount):
                _, pos = _read_dns_name(data, pos)
                pos += 4
            for _ in range(ancount):
                if pos >= len(data):
                    break
                _, pos = _read_dns_name(data, pos)
                if pos + 10 > len(data):
                    break
                rtype, _rclass, _ttl, rdlen = struct.unpack_from("!HHIH", data, pos)
                pos += 10
                if rtype == 12 and pos + rdlen <= len(data):
                    svc, _ = _read_dns_name(data, pos)
                    if svc and (addr[0], svc) not in seen:
                        seen.add((addr[0], svc))
                        services.append({"ip": addr[0], "service": svc})
                pos += rdlen
    except OSError:
        pass
    finally:
        sock.close()
    return services
