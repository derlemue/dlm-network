"""CTF- & Recon-Analyzer-Plugin: Active Directory, Enterprise-LAN, 802.1X/EAPOL & HSRP/VRRP-Virtual-MACs.

Rein passiv aus dem PCAP:
- NTLMSSP Type-2-Challenge-Metadaten (NetBIOS-/DNS-Domäne, Computername, OS-Build)
- SMB/SMB2 Dialects & Signing-Status (erforderlich / aktiviert)
- Kerberos Realms, Principals & Encryption Types
- 802.1X / EAPOL & EAP-Typen (z. B. MD5, TLS, PEAP, TTLS)
- Virtuelle Redundanz-MAC-Adressen (Cisco HSRP v1/v2 `00:00:0c:07:ac:xx` / `00:00:0c:9f:fx:xx`,
  VRRP `00:00:5e:00:01:xx`)
"""

from __future__ import annotations

from typing import Any

from dlm_network.analyzers import AnalysisContext, BaseAnalyzer

EAP_TYPE_NAMES: dict[str, str] = {
    "1": "Identity",
    "4": "MD5-Challenge",
    "13": "EAP-TLS",
    "17": "LEAP",
    "21": "EAP-TTLS",
    "25": "PEAP",
    "26": "EAP-MSCHAPv2",
    "43": "EAP-FAST",
}

SMB2_DIALECTS: dict[str, str] = {
    "0x0202": "SMB 2.0.2",
    "0x0210": "SMB 2.1",
    "0x0300": "SMB 3.0",
    "0x0302": "SMB 3.0.2",
    "0x0311": "SMB 3.1.1",
}


def detect_virtual_gateway_mac(mac: str) -> str | None:
    """Erkennt bekannte HSRP- und VRRP-Virtual-MAC-Präfixe."""
    m = mac.lower().strip()
    if m.startswith("00:00:0c:07:ac:"):
        grp = int(m.split(":")[-1], 16)
        return f"Cisco HSRP v1 (Group {grp})"
    if m.startswith("00:00:0c:9f:f"):
        return "Cisco HSRP v2"
    if m.startswith("00:00:5e:00:01:"):
        vrid = int(m.split(":")[-1], 16)
        return f"VRRP IPv4 (VRID {vrid})"
    if m.startswith("00:00:5e:00:02:"):
        vrid = int(m.split(":")[-1], 16)
        return f"VRRP IPv6 (VRID {vrid})"
    if m.startswith("00:07:b4:00:"):
        return "Cisco GLBP"
    return None


class ADEnterpriseAnalyzer(BaseAnalyzer):
    name = "ad_enterprise"
    title = "Active Directory, SMB/NTLM, 802.1X/EAPOL & Virtual-Gateway-MACs"
    description = "NTLMSSP-Hostinfos, SMB-Signing/Dialects, Kerberos, 802.1X/EAPOL und HSRP/VRRP-MACs"

    def analyze(self, ctx: AnalysisContext) -> dict[str, Any]:
        # 1. NTLMSSP Type-2 Challenge (Server offenbart Domain, FQDN, OS-Version!)
        ntlm_targets: list[dict[str, str]] = []
        ntlm_seen: set[tuple[str, str, str]] = set()
        for row in ctx.run_tshark_fields(
            "ntlmssp.messagetype == 0x00000002",
            [
                "ip.src",
                "ntlmssp.challenge.target_name",
                "ntlmssp.ntlmv2_response.nb_domain_name",
                "ntlmssp.ntlmv2_response.nb_computer_name",
                "ntlmssp.ntlmv2_response.dns_domain_name",
                "ntlmssp.ntlmv2_response.dns_computer_name",
                "ntlmssp.version.major",
                "ntlmssp.version.minor",
                "ntlmssp.version.build",
            ],
        ):
            src, tname, nb_dom, nb_comp, dns_dom, dns_comp, vmaj, vmin, vbuild = row
            sig = (src, tname, dns_comp or nb_comp)
            if sig in ntlm_seen or not src:
                continue
            ntlm_seen.add(sig)
            os_ver = f"{vmaj}.{vmin}.{vbuild}" if vmaj else ""
            ntlm_targets.append(
                {
                    "server_ip": src,
                    "target_name": tname,
                    "netbios_domain": nb_dom,
                    "netbios_computer": nb_comp,
                    "dns_domain": dns_dom,
                    "dns_computer": dns_comp,
                    "os_version": os_ver,
                }
            )

        # 2. SMB2 Negotiate Response (Dialect & Signing-Status)
        smb_servers: list[dict[str, Any]] = []
        smb_seen: set[tuple[str, str]] = set()
        for row in ctx.run_tshark_fields(
            "smb2.cmd == 0 and smb2.flags.response == 1",
            ["ip.src", "smb2.dialect", "smb2.sec_mode.sign_enabled", "smb2.sec_mode.sign_required"],
        ):
            src, dialect, sign_en, sign_req = row
            if not src or (src, dialect) in smb_seen:
                continue
            smb_seen.add((src, dialect))
            smb_servers.append(
                {
                    "server_ip": src,
                    "dialect": SMB2_DIALECTS.get(dialect.lower(), dialect),
                    "signing_enabled": sign_en in ("1", "True", "true"),
                    "signing_required": sign_req in ("1", "True", "true"),
                }
            )

        # 3. Kerberos Realms & Principals
        kerberos_info: list[dict[str, str]] = []
        krb_seen: set[tuple[str, str]] = set()
        for row in ctx.run_tshark_fields(
            "kerberos",
            ["ip.src", "ip.dst", "kerberos.realm", "kerberos.CNameString", "kerberos.SNameString", "kerberos.etype"],
        ):
            src, dst, realm, cname, sname, etype = row
            if not realm or (realm, cname or sname) in krb_seen:
                continue
            krb_seen.add((realm, cname or sname))
            kerberos_info.append(
                {
                    "src_ip": src,
                    "dst_ip": dst,
                    "realm": realm,
                    "client_principal": cname,
                    "service_principal": sname,
                    "etypes": etype,
                }
            )

        # 4. 802.1X / EAPOL & EAP
        eapol_findings: list[dict[str, str]] = []
        eap_seen: set[tuple[str, str, str]] = set()
        for row in ctx.run_tshark_fields(
            "eapol or eap",
            ["eth.src", "eth.dst", "eapol.type", "eap.type", "eap.identity"],
        ):
            src_m, dst_m, eapol_t, eap_t, eap_id = row
            eap_name = EAP_TYPE_NAMES.get(eap_t, eap_t) if eap_t else ""
            sig = (src_m.lower(), eap_name, eap_id)
            if sig in eap_seen or not src_m:
                continue
            eap_seen.add(sig)
            eapol_findings.append(
                {
                    "src_mac": src_m.lower(),
                    "dst_mac": dst_m.lower(),
                    "eapol_type": eapol_t,
                    "eap_method": eap_name,
                    "identity": eap_id,
                }
            )

        # 5. Virtuelle Gateway-MACs (HSRP / VRRP / GLBP) aus Ethernet- & ARP-Frames
        vmacs: list[dict[str, str]] = []
        vmac_seen: set[str] = set()
        for row in ctx.run_tshark_fields("eth", ["eth.src", "ip.src"]):
            mac_s, ip_s = row[0].lower(), row[1]
            if not mac_s or mac_s in vmac_seen:
                continue
            proto_label = detect_virtual_gateway_mac(mac_s)
            if proto_label:
                vmac_seen.add(mac_s)
                vmacs.append({"mac": mac_s, "ip": ip_s, "redundancy_protocol": proto_label})

        return {
            "ntlm_targets": ntlm_targets[:50],
            "smb_servers": smb_servers[:50],
            "kerberos": kerberos_info[:50],
            "eapol_8021x": eapol_findings[:50],
            "virtual_gateway_macs": vmacs,
        }
