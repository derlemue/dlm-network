"""CTF-Analyzer-Plugin: Layer-2-, VLAN-, Routing-, Windows/LAN- & Tunnel-Protokolle.

Erkennt u. a. 802.1Q VLAN-Tags (inkl. QinQ), OSPF, EIGRP, RIP, BGP, HSRP, VRRP,
LLMNR, SMB/SMB2, DHCPv6, ICMPv6 NDP sowie VPN-/Tunnel-Protokolle (WireGuard, OpenVPN, GRE, VXLAN, IPsec).
"""

from __future__ import annotations

from typing import Any

from dlm_network.analyzers import AnalysisContext, BaseAnalyzer


class L2RoutingInfraAnalyzer(BaseAnalyzer):
    name = "l2_routing"
    title = "VLANs, Routing- & Infrastrukturprotokolle"
    description = "802.1Q VLAN/QinQ, OSPF/BGP/EIGRP/RIP/HSRP/VRRP, LLMNR, SMB, DHCPv6, NDP & Tunnel"

    def analyze(self, ctx: AnalysisContext) -> dict[str, Any]:
        present = ctx.ensure_present_protocols()

        # 1. 802.1Q VLANs & QinQ
        vlan_ids: dict[str, dict[str, Any]] = {}
        if not present or "vlan" in present:
            for row in ctx.run_tshark_fields("vlan", ["vlan.id", "eth.src", "eth.dst"]):
                vids_raw, src_mac, dst_mac = row
                if not vids_raw:
                    continue
                vids = [v.strip() for v in vids_raw.split(",") if v.strip()]
                is_qinq = len(vids) > 1
                key = "/".join(vids)
                entry = vlan_ids.setdefault(
                    key,
                    {
                        "vlan_stack": vids,
                        "qinq": is_qinq,
                        "packets": 0,
                        "sample_src_macs": set(),
                    },
                )
                entry["packets"] += 1
                if src_mac:
                    entry["sample_src_macs"].add(src_mac.lower())

        vlans = [
            {
                "vlan_stack": v["vlan_stack"],
                "qinq": v["qinq"],
                "packets": v["packets"],
                "sample_src_macs": sorted(v["sample_src_macs"])[:10],
            }
            for _, v in sorted(vlan_ids.items())
        ]

        # 2. Routing- & Redundanzprotokolle (OSPF, HSRP, VRRP, BGP, EIGRP, RIP) — TShark 4.6 kompatibel & gated
        routing_findings: list[dict[str, Any]] = []
        routing_specs = [
            ("OSPF", "ospf", {"ospf"}, ["ip.src", "ospf.srcrouter", "ospf.area_id", "ospf.auth.type"]),
            ("HSRP", "hsrp", {"hsrp"}, ["ip.src", "hsrp.group", "hsrp.virt_ip", "hsrp.auth_data"]),
            ("VRRP", "vrrp", {"vrrp"}, ["ip.src", "vrrp.virt_rtr_id", "vrrp.prio", "vrrp.ip_addr"]),
            ("BGP", "bgp", {"bgp"}, ["ip.src", "ip.dst", "bgp.open.myas", "bgp.open.identifier"]),
            ("EIGRP", "eigrp", {"eigrp"}, ["ip.src", "eigrp.as", "eigrp.opcode", "eigrp.ipv4.destination"]),
            ("RIP", "rip", {"rip"}, ["ip.src", "rip.version", "rip.ip", "rip.netmask"]),
        ]
        for proto_name, flt, gate, flds in routing_specs:
            if present and not (gate & present):
                continue
            seen: set[tuple[str, ...]] = set()
            for row in ctx.run_tshark_fields(flt, flds):
                sig = tuple(row)
                if sig in seen or not any(row):
                    continue
                seen.add(sig)
                routing_findings.append(
                    {
                        "protocol": proto_name,
                        "fields": dict(zip(flds, row)),
                    }
                )

        # 3. LLMNR
        llmnr: list[dict[str, str]] = []
        llmnr_seen: set[tuple[str, str]] = set()
        for row in ctx.run_tshark_fields("llmnr", ["ip.src", "ipv6.src", "dns.qry.name", "dns.flags.response"]):
            src = row[0] or row[1]
            qname = row[2]
            if not qname or (src, qname) in llmnr_seen:
                continue
            llmnr_seen.add((src, qname))
            llmnr.append(
                {
                    "src_ip": src,
                    "query_name": qname,
                    "type": "Response" if row[3] in ("1", "True", "true") else "Query",
                }
            )

        # 4. SMB / SMB2
        smb_hosts: list[dict[str, str]] = []
        smb_seen: set[tuple[str, str, str]] = set()
        for row in ctx.run_tshark_fields(
            "smb or smb2",
            ["ip.src", "ip.dst", "smb2.tree", "smb.path", "smb2.filename"],
        ):
            src, dst, tree, path, fname = row
            detail = tree or path or fname
            sig = (src, dst, detail)
            if sig in smb_seen or not (src and dst):
                continue
            smb_seen.add(sig)
            smb_hosts.append({"src_ip": src, "dst_ip": dst, "resource": detail})

        # 5. DHCPv6 & ICMPv6 NDP (NS/NA)
        dhcpv6_cnt = len(ctx.run_tshark_fields("dhcpv6", ["ipv6.src"]))
        ndp_hosts: list[dict[str, str]] = []
        ndp_seen: set[tuple[str, str]] = set()
        for row in ctx.run_tshark_fields(
            "icmpv6.type == 135 or icmpv6.type == 136",
            ["ipv6.src", "eth.src", "icmpv6.nd.ns.target_address", "icmpv6.nd.na.target_address"],
        ):
            src6, mac, ns_t, na_t = row
            target = ns_t or na_t
            sig = (src6, target)
            if sig in ndp_seen or not src6:
                continue
            ndp_seen.add(sig)
            ndp_hosts.append({"src_ipv6": src6, "src_mac": mac.lower(), "target_ipv6": target})

        # 6. VPN / Tunnel-Erkennung (protocol-gated)
        tunnels: list[dict[str, Any]] = []
        tunnel_specs = [
            ("WireGuard", "wg", {"wg"}),
            ("OpenVPN", "openvpn", {"openvpn"}),
            ("GRE", "gre", {"gre"}),
            ("VXLAN", "vxlan", {"vxlan"}),
            ("IPsec/ESP", "esp or isakmp", {"esp", "isakmp"}),
            ("DTLS", "dtls", {"dtls"}),
        ]
        for tname, tflt, gate in tunnel_specs:
            if present and not (gate & present):
                continue
            rows = ctx.run_tshark_fields(tflt, ["ip.src", "ip.dst"])
            if rows:
                peers = sorted({f"{r[0]} -> {r[1]}" for r in rows if r[0] and r[1]})[:15]
                tunnels.append({"protocol": tname, "packets": len(rows), "sample_peers": peers})

        return {
            "vlans": vlans,
            "routing_protocols": routing_findings[:100],
            "llmnr": llmnr[:100],
            "smb": smb_hosts[:100],
            "dhcpv6_packets": dhcpv6_cnt,
            "ipv6_ndp": ndp_hosts[:100],
            "tunnels": tunnels,
        }
