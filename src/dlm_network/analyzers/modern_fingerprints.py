"""CTF- & Recon-Analyzer-Plugin: JA4/JA4S, HASSH (SSH), QUIC/HTTP3, Cloud/CNI-Overlays & Asymmetrisches Routing (dlm-network v6).

Rein passiv aus dem PCAP:
1. JA4 (FoxIO-Spezifikation) & JA4S – modernere, gegen Extension-Randomisierung robuste TLS-Fingerprints.
2. HASSH & HASSH-Server – MD5-Fingerprints aus passiven SSH_MSG_KEXINIT-Paketen (inkl. Client/Server-Bannern).
3. QUIC / HTTP/3 – Versionen, Connection-IDs & TLS-SNI.
4. Cloud-, Container- & Virtualisierungs-Signale (Geneve, IPIP, `*.svc.cluster.local`, Docker/KVM/Proxmox/VMware/Hyper-V OUIs).
5. Asymmetrisches Routing – auffällige TTL-Differenzen zwischen Hin- und Rückweg desselben Host-Paares.
"""

from __future__ import annotations

import hashlib
from collections import defaultdict
from typing import Any

from dlm_network.analyzers import AnalysisContext, BaseAnalyzer
from dlm_network.analyzers.passive_fingerprinting import GREASE_VALUES

TLS_VER_TO_JA4 = {
    "0x0304": "13",
    "772": "13",
    "0x0303": "12",
    "771": "12",
    "0x0302": "11",
    "770": "11",
    "0x0301": "10",
    "769": "10",
}

VIRT_OUI_PREFIXES: dict[str, str] = {
    "00:05:69": "VMware",
    "00:0c:29": "VMware",
    "00:1c:14": "VMware",
    "00:50:56": "VMware",
    "00:15:5d": "Microsoft Hyper-V",
    "08:00:27": "VirtualBox",
    "52:54:00": "QEMU / KVM / Proxmox",
    "bc:24:11": "Proxmox VE",
    "02:42:ac": "Docker Bridge Container",
    "00:16:3e": "Xen / AWS EC2",
}


def _hex4_list(raw: str) -> list[str]:
    if not raw:
        return []
    out: list[str] = []
    for tok in raw.split(","):
        t = tok.strip().lower()
        if not t or t in GREASE_VALUES:
            continue
        try:
            val = int(t, 16) if t.startswith("0x") else int(t)
            if str(val) not in GREASE_VALUES:
                out.append(f"{val:04x}")
        except ValueError:
            continue
    return out


def compute_ja4(
    proto: str,
    tls_ver: str,
    supported_versions: str,
    sni: str,
    ciphers: str,
    extensions: str,
    alpn: str,
    sig_algs: str,
) -> str:
    """Berechnet einen JA4-Fingerprint (`<proto><ver><sni><ccnt><ecnt>_<chash>_<ehash>`)."""
    p_char = "q" if proto.lower() == "quic" else "t"
    # Höchste unterstützte TLS-Version bevorzugen (TLS 1.3 steht oft in supported_versions)
    ver_candidates = _hex4_list(supported_versions) + _hex4_list(tls_ver)
    ver_code = "00"
    for cand in ("0304", "0303", "0302", "0301"):
        if cand in ver_candidates:
            ver_code = TLS_VER_TO_JA4.get(f"0x{cand}", "00")
            break
    sni_char = "d" if (sni and not sni.replace(".", "").isdigit()) else "i"

    c_list = _hex4_list(ciphers)
    e_list = _hex4_list(extensions)
    # Für JA4_c werden SNI (0000) und ALPN (0010) aus dem Extension-Hash ausgeschlossen und sortiert
    e_for_hash = sorted(e for e in e_list if e not in ("0000", "0010"))
    s_list = _hex4_list(sig_algs)

    alpn_first = alpn.split(",")[0].strip() if alpn else ""
    if len(alpn_first) >= 2:
        alpn_tag = f"{alpn_first[0]}{alpn_first[-1]}"
    elif len(alpn_first) == 1:
        alpn_tag = f"{alpn_first[0]}{alpn_first[0]}"
    else:
        alpn_tag = "00"

    ja4_a = f"{p_char}{ver_code}{sni_char}{min(99, len(c_list)):02d}{min(99, len(e_list)):02d}{alpn_tag}"
    ja4_b = hashlib.sha256(",".join(sorted(c_list)).encode("ascii")).hexdigest()[:12] if c_list else "000000000000"
    ext_str = ",".join(e_for_hash) + ("_" + ",".join(s_list) if s_list else "")
    ja4_c = hashlib.sha256(ext_str.encode("ascii")).hexdigest()[:12] if ext_str else "000000000000"
    return f"{ja4_a}_{ja4_b}_{ja4_c}"


def compute_hassh(kex: str, enc: str, mac: str, comp: str) -> tuple[str, str]:
    """Berechnet HASSH / HASSH-Server (MD5 über `kex;encryption;mac;compression`)."""
    hassh_str = f"{kex.strip()};{enc.strip()};{mac.strip()};{comp.strip()}"
    return hassh_str, hashlib.md5(hassh_str.encode("ascii")).hexdigest()  # noqa: S324


class ModernFingerprintsAnalyzer(BaseAnalyzer):
    name = "modern_fingerprints"
    title = "JA4, HASSH (SSH), QUIC/HTTP3, Cloud-Overlays & Asymmetrisches Routing"
    description = "JA4-TLS-Fingerprints, SSH-HASSH, QUIC-SNI, Container/Virt-Erkennung und TTL-Asymmetrie"

    def analyze(self, ctx: AnalysisContext) -> dict[str, Any]:
        # 1. JA4 (TLS ClientHello)
        ja4_clients: list[dict[str, str]] = []
        ja4_seen: set[tuple[str, str, str]] = set()
        for row in ctx.run_tshark_fields(
            "tls.handshake.type == 1",
            [
                "ip.src",
                "ip.dst",
                "tls.handshake.version",
                "tls.handshake.extensions.supported_version",
                "tls.handshake.extensions_server_name",
                "tls.handshake.ciphersuite",
                "tls.handshake.extension.type",
                "tls.handshake.extensions_alpn_str",
                "tls.handshake.sig_hash_alg",
            ],
        ):
            src, dst, ver, sup_ver, sni, ciphers, exts, alpn, sigs = row
            if not ver:
                continue
            ja4 = compute_ja4("tcp", ver, sup_ver, sni, ciphers, exts, alpn, sigs)
            sig = (src, ja4, sni)
            if sig in ja4_seen:
                continue
            ja4_seen.add(sig)
            ja4_clients.append({"src_ip": src, "dst_ip": dst, "sni": sni, "ja4": ja4, "alpn": alpn})

        # 2. HASSH & SSH-Versionen aus PCAP
        ssh_fingerprints: list[dict[str, str]] = []
        ssh_seen: set[tuple[str, str, str]] = set()
        for row in ctx.run_tshark_fields(
            "ssh.message_code == 20",
            [
                "ip.src",
                "ip.dst",
                "tcp.dstport",
                "ssh.kex_algorithms",
                "ssh.encryption_algorithms_client_to_server",
                "ssh.mac_algorithms_client_to_server",
                "ssh.compression_algorithms_client_to_server",
                "ssh.encryption_algorithms_server_to_client",
                "ssh.mac_algorithms_server_to_client",
                "ssh.compression_algorithms_server_to_client",
            ],
        ):
            src, dst, dport, kex, ec2s, mc2s, cc2s, es2c, ms2c, cs2c = row
            if not kex:
                continue
            is_client = dport in ("22", "2222", "2200")
            enc, mac_a, comp = (ec2s, mc2s, cc2s) if is_client else (es2c, ms2c, cs2c)
            raw_h, md5_h = compute_hassh(kex, enc, mac_a, comp)
            role = "HASSH (Client)" if is_client else "HASSH-Server"
            sig = (src, role, md5_h)
            if sig in ssh_seen:
                continue
            ssh_seen.add(sig)
            ssh_fingerprints.append(
                {"src_ip": src, "dst_ip": dst, "role": role, "hassh": md5_h, "raw_preview": raw_h[:100]}
            )

        # 3. QUIC / HTTP/3
        quic_flows: list[dict[str, str]] = []
        quic_seen: set[tuple[str, str, str]] = set()
        for row in ctx.run_tshark_fields(
            "quic",
            ["ip.src", "ip.dst", "quic.version", "tls.handshake.extensions_server_name"],
        ):
            src, dst, qver, qsni = row
            sig = (src, dst, qsni or qver)
            if sig in quic_seen or not src:
                continue
            quic_seen.add(sig)
            quic_flows.append({"src_ip": src, "dst_ip": dst, "version": qver, "sni": qsni})

        # 4. Cloud-/Container-/Virtualisierungs-Signale
        virt_hosts: list[dict[str, str]] = []
        virt_seen: set[str] = set()
        for row in ctx.run_tshark_fields("eth", ["eth.src", "ip.src"]):
            mac_l, ip_s = row[0].lower(), row[1]
            if not mac_l or mac_l in virt_seen:
                continue
            prefix = mac_l[:8]
            if prefix in VIRT_OUI_PREFIXES:
                virt_seen.add(mac_l)
                virt_hosts.append({"mac": mac_l, "ip": ip_s, "platform": VIRT_OUI_PREFIXES[prefix]})

        k8s_dns = sorted(
            {
                r[0]
                for r in ctx.run_tshark_fields("dns.qry.name contains \"svc.cluster.local\"", ["dns.qry.name"])
                if r[0]
            }
        )
        overlay_geneve = len(ctx.run_tshark_fields("geneve", ["ip.src"]))
        overlay_ipip = len(ctx.run_tshark_fields("ip.proto == 4", ["ip.src"]))

        # 5. Asymmetrisches Routing (TTL-Differenz zwischen A->B und B->A)
        pair_ttls: dict[tuple[str, str], list[int]] = defaultdict(list)
        for row in ctx.run_tshark_fields("ip", ["ip.src", "ip.dst", "ip.ttl"]):
            src, dst, ttl_s = row
            if src and dst and ttl_s.isdigit():
                pair_ttls[(src, dst)].append(int(ttl_s))

        asymmetric_pairs: list[dict[str, Any]] = []
        checked: set[tuple[str, str]] = set()
        for (a, b), ttls_ab in pair_ttls.items():
            if (b, a) not in pair_ttls or (b, a) in checked:
                continue
            checked.add((a, b))
            # Hop-Distanz relativ zur nächsten Standard-Start-TTL (64, 128, 255) schätzen
            def _hops(t: int) -> int:
                base = 64 if t <= 64 else (128 if t <= 128 else 255)
                return base - t

            h_ab = _hops(ttls_ab[0])
            h_ba = _hops(pair_ttls[(b, a)][0])
            if abs(h_ab - h_ba) >= 3:
                asymmetric_pairs.append(
                    {
                        "host_a": a,
                        "host_b": b,
                        "est_hops_a_to_b": h_ab,
                        "est_hops_b_to_a": h_ba,
                        "delta_hops": abs(h_ab - h_ba),
                    }
                )

        return {
            "ja4_clients": ja4_clients[:100],
            "ssh_hassh": ssh_fingerprints[:50],
            "quic_flows": quic_flows[:50],
            "virtualization_and_cloud": {
                "virtual_hosts": virt_hosts[:60],
                "k8s_dns_queries": k8s_dns[:30],
                "geneve_packets": overlay_geneve,
                "ipip_packets": overlay_ipip,
            },
            "asymmetric_routing": asymmetric_pairs[:30],
        }
