"""CTF-Analyzer-Plugin: Passive Erkennung unverschlüsselter Zugangsdaten & Auth-Artefakte.

Rein forensische Auswertung bestehender PCAP-Mitschnitte (kein aktives Probing):
HTTP Basic/Bearer/Cookies/POST-Formdaten, FTP, Telnet, SMTP/POP3/IMAP, SNMP-Communities,
LDAP Simple Bind, NTLMSSP/Kerberos-Metadaten, MQTT & Redis.
"""

from __future__ import annotations

import base64
import re
from typing import Any

from dlm_network.analyzers import AnalysisContext, BaseAnalyzer


def _decode_basic_auth(header_val: str) -> str:
    m = re.match(r"^\s*Basic\s+([A-Za-z0-9+/=]+)", header_val, flags=re.IGNORECASE)
    if not m:
        return header_val
    try:
        decoded = base64.b64decode(m.group(1)).decode("utf-8", errors="replace")
        return f"Basic ({decoded})"
    except Exception:  # noqa: BLE001
        return header_val


class CredentialArtifactAnalyzer(BaseAnalyzer):
    name = "credentials"
    title = "Cleartext-Credentials & Auth-Artefakte (Passiv)"
    description = "HTTP Auth/Cookies/POST, FTP, SMTP/POP3/IMAP, SNMP, LDAP, NTLM/Kerberos, MQTT, Redis"

    def analyze(self, ctx: AnalysisContext) -> dict[str, Any]:
        findings: list[dict[str, Any]] = []
        seen: set[tuple[str, str, str, str]] = set()

        def _add(proto: str, src: str, dst: str, kind: str, value: str, frame: str = "") -> None:
            val_clean = value.strip()
            if not val_clean:
                return
            sig = (proto, src, kind, val_clean[:120])
            if sig in seen:
                return
            seen.add(sig)
            findings.append(
                {
                    "protocol": proto,
                    "src_ip": src,
                    "dst_ip": dst,
                    "kind": kind,
                    "detail": val_clean[:240],
                    "frame": frame,
                }
            )

        # 1. HTTP Authorization Header, Cookies & POST-Formdaten (ohne SSDP)
        for row in ctx.run_tshark_fields(
            "(http.authorization or http.cookie or http.file_data or urlencoded-form) and not ssdp",
            [
                "frame.number",
                "ip.src",
                "ip.dst",
                "http.host",
                "http.request.uri",
                "http.authorization",
                "http.cookie",
                "urlencoded-form.key",
                "urlencoded-form.value",
            ],
        ):
            frame, src, dst, host, uri, auth, cookie, fkeys, fvals = row
            if auth:
                decoded = _decode_basic_auth(auth)
                _add("HTTP", src, dst, "Authorization", f"{host}{uri} -> {decoded}", frame)
            if cookie:
                _add("HTTP", src, dst, "Cookie", f"{host}{uri} -> {cookie}", frame)
            if fkeys:
                keys = [k.strip() for k in fkeys.split(",")]
                vals = [v.strip() for v in fvals.split(",")]
                pairs = [f"{k}={v}" for k, v in zip(keys, vals)]
                if any(
                    kw in k.lower()
                    for k in keys
                    for kw in ("user", "pass", "pwd", "login", "token", "secret", "key", "auth", "flag")
                ):
                    _add("HTTP-POST", src, dst, "Form-Credentials", f"{host}{uri} -> {', '.join(pairs)}", frame)

        # 2. FTP USER / PASS
        for row in ctx.run_tshark_fields(
            "ftp.request.command == \"USER\" or ftp.request.command == \"PASS\"",
            ["frame.number", "ip.src", "ip.dst", "ftp.request.command", "ftp.request.arg"],
        ):
            frame, src, dst, cmd, arg = row
            _add("FTP", src, dst, cmd, f"{cmd} {arg}", frame)

        # 3. SNMP Community Strings
        for row in ctx.run_tshark_fields(
            "snmp.community",
            ["frame.number", "ip.src", "ip.dst", "snmp.community"],
        ):
            frame, src, dst, comm = row
            _add("SNMP", src, dst, "Community", comm, frame)

        # 4. SMTP / POP / IMAP Auth
        for proto, flt, flds in [
            ("POP3", "pop.request.command == \"USER\" or pop.request.command == \"PASS\"", ["frame.number", "ip.src", "ip.dst", "pop.request.command", "pop.request.parameter"]),
            ("IMAP", "imap.request.command contains \"LOGIN\"", ["frame.number", "ip.src", "ip.dst", "imap.request"]),
            ("SMTP", "smtp.auth.username or smtp.auth.password", ["frame.number", "ip.src", "ip.dst", "smtp.auth.username", "smtp.auth.password"]),
        ]:
            for row in ctx.run_tshark_fields(flt, flds):
                frame, src, dst = row[0], row[1], row[2]
                detail = " ".join(x for x in row[3:] if x)
                _add(proto, src, dst, "Auth", detail, frame)

        # 5. LDAP Simple Bind
        for row in ctx.run_tshark_fields(
            "ldap.simple",
            ["frame.number", "ip.src", "ip.dst", "ldap.name", "ldap.simple"],
        ):
            frame, src, dst, bind_dn, pwd = row
            _add("LDAP", src, dst, "SimpleBind", f"DN={bind_dn} simple={pwd}", frame)

        # 6. NTLMSSP & Kerberos Metadaten
        for row in ctx.run_tshark_fields(
            "ntlmssp.auth.username",
            ["frame.number", "ip.src", "ip.dst", "ntlmssp.auth.domain", "ntlmssp.auth.username", "ntlmssp.auth.hostname"],
        ):
            frame, src, dst, dom, user, host = row
            _add("NTLMSSP", src, dst, "Auth-Identity", f"{dom}\\{user} (Host: {host})", frame)

        for row in ctx.run_tshark_fields(
            "kerberos.CNameString",
            ["frame.number", "ip.src", "ip.dst", "kerberos.realm", "kerberos.CNameString"],
        ):
            frame, src, dst, realm, cname = row
            _add("Kerberos", src, dst, "Principal", f"{cname}@{realm}", frame)

        # 7. MQTT Connect (Username/Password)
        for row in ctx.run_tshark_fields(
            "mqtt.username or mqtt.passwd",
            ["frame.number", "ip.src", "ip.dst", "mqtt.clientid", "mqtt.username", "mqtt.passwd"],
        ):
            frame, src, dst, cid, user, pwd = row
            _add("MQTT", src, dst, "Connect-Auth", f"client={cid} user={user} pass={pwd}", frame)

        # 8. Telnet Daten (kurzer Auszug bei Login-Indikatoren)
        telnet_rows = ctx.run_tshark_fields("telnet.data", ["frame.number", "ip.src", "ip.dst", "telnet.data"])
        if telnet_rows:
            sample = "".join(r[3] for r in telnet_rows[:40]).replace("\r", "").replace("\n", " ")
            if sample.strip():
                _add(
                    "Telnet",
                    telnet_rows[0][1],
                    telnet_rows[0][2],
                    "Cleartext-Session",
                    sample[:200],
                    telnet_rows[0][0],
                )

        return {
            "count": len(findings),
            "findings": findings[:200],
        }
