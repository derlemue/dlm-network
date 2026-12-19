"""CTF- & Recon-Analyzer-Plugin: IPv6-First-Class-Recon (EUI-64-MAC-Extraktion, Rogue-RA, NDP, DHCPv6).

Deckt ab:
- Vollständige IPv6-Host-Liste (Link-Local, ULA, Global)
- Automatische EUI-64-Erkennung (`ff:fe` im Interface-Identifier) und Rückrechnung der realen
  Hardware-MAC-Adresse inkl. OUI-Hersteller (deckt echte Hardware-MACs selbst bei IPv4-LAA auf!)
- Erkennung mehrerer Router-Advertisement-Quellen (potenzielles Rogue-RA)
- DHCPv6- & IPv6-DNS-Beobachtungen (`AAAA` / `ip6.arpa`)
"""

from __future__ import annotations

import ipaddress
from collections import defaultdict
from typing import Any, Optional

from dlm_network.analyzers import AnalysisContext, BaseAnalyzer


def extract_mac_from_eui64(ipv6_str: str) -> Optional[str]:
    """Extrahiert die ursprüngliche 48-Bit-MAC-Adresse aus einer EUI-64-IPv6-Adresse (`ff:fe`)."""
    try:
        addr = ipaddress.IPv6Address(ipv6_str.strip())
    except ValueError:
        return None
    packed = addr.packed
    iid = packed[8:]  # 8-Byte Interface Identifier
    if iid[3] == 0xFF and iid[4] == 0xFE:
        # Universal/Local-Bit (Bit 1 im ersten Byte) zurückkippen
        b0 = iid[0] ^ 0x02
        mac_bytes = bytes([b0, iid[1], iid[2], iid[5], iid[6], iid[7]])
        return ":".join(f"{b:02x}" for b in mac_bytes)
    return None


def classify_ipv6(ipv6_str: str) -> str:
    try:
        addr = ipaddress.IPv6Address(ipv6_str.strip())
    except ValueError:
        return "invalid"
    if addr.is_loopback:
        return "loopback"
    if addr.is_multicast:
        return "multicast"
    if addr.is_link_local:
        return "link-local (fe80::/10)"
    if addr.is_private:
        return "ULA (fc00::/7)"
    if addr.is_global:
        return "global"
    return "other"


class IPv6ReconAnalyzer(BaseAnalyzer):
    name = "ipv6_recon"
    title = "IPv6-Recon (EUI-64-MACs, Rogue-RA, NDP & DHCPv6)"
    description = "IPv6-Hosts, EUI-64-Hardware-MAC-Dekodierung, Rogue-RA-Prüfung, NDP und DHCPv6"

    def analyze(self, ctx: AnalysisContext) -> dict[str, Any]:
        oui = ctx.oui_lookup
        hosts: dict[str, dict[str, Any]] = {}

        for row in ctx.run_tshark_fields("ipv6", ["ipv6.src", "eth.src"]):
            ip6, eth_mac = row
            if not ip6:
                continue
            try:
                addr = ipaddress.IPv6Address(ip6)
                if addr.is_multicast or addr.is_unspecified:
                    continue
            except ValueError:
                continue

            mac_l = eth_mac.lower() if eth_mac else ""
            if ip6 not in hosts:
                eui64_mac = extract_mac_from_eui64(ip6)
                vendor = oui.lookup(eui64_mac or mac_l) if oui is not None else "Unbekannt"
                hosts[ip6] = {
                    "ipv6": ip6,
                    "scope": classify_ipv6(ip6),
                    "eth_mac": mac_l,
                    "eui64_decoded_mac": eui64_mac,
                    "eui64_mac_mismatch": bool(eui64_mac and mac_l and eui64_mac != mac_l),
                    "vendor": vendor,
                    "packets": 0,
                }
            hosts[ip6]["packets"] += 1

        # Router Advertisements auf mehrere Quellen (Rogue-RA-Indikator) prüfen
        ra_senders: dict[str, dict[str, Any]] = {}
        for row in ctx.run_tshark_fields(
            "icmpv6.type == 134",
            ["ipv6.src", "eth.src", "icmpv6.opt.prefix", "icmpv6.opt.prefix.length", "icmpv6.opt.rdnss", "icmpv6.nd.ra.router_lifetime"],
        ):
            src6, mac, pfx, plen, rdnss, lft = row
            if not src6:
                continue
            ra_senders[src6] = {
                "src_ipv6": src6,
                "src_mac": mac.lower(),
                "prefix": f"{pfx}/{plen}" if pfx and plen else pfx,
                "rdnss": rdnss,
                "router_lifetime": lft,
            }

        # DHCPv6 Server/Client-Beobachtungen (TShark 4.6 kompatible Feldnamen)
        dhcpv6_msgs: list[dict[str, str]] = []
        seen_d6: set[tuple[str, str]] = set()
        if not ctx.ensure_present_protocols() or "dhcpv6" in ctx.ensure_present_protocols():
            for row in ctx.run_tshark_fields("dhcpv6", ["ipv6.src", "dhcpv6.msgtype", "dhcpv6.dns_server", "dhcpv6.option.type_str"]):
                src6, mtype, dns6, opt_str = row
                if (src6, mtype) in seen_d6 or not src6:
                    continue
                seen_d6.add((src6, mtype))
                dhcpv6_msgs.append({"src_ipv6": src6, "msg_type": mtype, "dns_servers": dns6, "domain": opt_str})

        eui64_hosts = [h for h in hosts.values() if h["eui64_decoded_mac"]]
        return {
            "host_count": len(hosts),
            "eui64_count": len(eui64_hosts),
            "hosts": sorted(hosts.values(), key=lambda x: x["ipv6"])[:150],
            "ra_senders": list(ra_senders.values()),
            "rogue_ra_suspect": len(ra_senders) > 1,
            "dhcpv6": dhcpv6_msgs[:50],
        }
