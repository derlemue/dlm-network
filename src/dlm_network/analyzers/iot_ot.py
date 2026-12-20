"""CTF- & Recon-Analyzer-Plugin: IoT-, OT- & ICS-Protokolle (MQTT, Modbus/TCP, CoAP, BACnet, UPnP).

Extrahiert rein passiv aus dem PCAP:
- MQTT: Broker-IP, Client-IDs, Subscribe-/Publish-Topics und unverschlüsselte Payloads
- Modbus/TCP (Port 502): Unit-IDs, Function Codes (lesbar dekodiert), Register-Adressen
- CoAP (Port 5683): Methoden, URI-Pfade & Payloads
- BACnet (Port 47808): Geräte-/Service-Frames
- UPnP / SSDP Device-Description-URLs (`LOCATION`)
"""

from __future__ import annotations

from typing import Any

from dlm_network.analyzers import AnalysisContext, BaseAnalyzer
from dlm_network.utils import hex_to_bytes_safe, try_decode_ascii

MODBUS_FUNC_NAMES: dict[str, str] = {
    "1": "Read Coils",
    "2": "Read Discrete Inputs",
    "3": "Read Holding Registers",
    "4": "Read Input Registers",
    "5": "Write Single Coil",
    "6": "Write Single Register",
    "15": "Write Multiple Coils",
    "16": "Write Multiple Registers",
    "43": "Read Device Identification",
}


class IoTOTAnalyzer(BaseAnalyzer):
    name = "iot_ot"
    title = "IoT-, OT- & ICS-Protokolle (MQTT, Modbus, CoAP, BACnet, UPnP)"
    description = "Extrahiert MQTT-Topics/Payloads, Modbus-Registerzugriffe, CoAP, BACnet und UPnP-URLs"

    def analyze(self, ctx: AnalysisContext) -> dict[str, Any]:
        # 1. MQTT (1883/tcp)
        mqtt_msgs: list[dict[str, str]] = []
        mqtt_seen: set[tuple[str, str, str, str]] = set()
        for row in ctx.run_tshark_fields(
            "mqtt",
            ["ip.src", "ip.dst", "mqtt.msgtype", "mqtt.clientid", "mqtt.topic", "mqtt.msg"],
        ):
            src, dst, mtype, cid, topic, msg_hex = row
            payload_txt = ""
            if msg_hex:
                raw = hex_to_bytes_safe(msg_hex)
                payload_txt = (try_decode_ascii(raw, 0.7) if raw else None) or msg_hex[:120]
            sig = (src, dst, topic, payload_txt[:80])
            if sig in mqtt_seen or not (topic or cid):
                continue
            mqtt_seen.add(sig)
            mqtt_msgs.append(
                {
                    "src_ip": src,
                    "dst_ip": dst,
                    "msg_type": mtype,
                    "client_id": cid,
                    "topic": topic,
                    "payload": payload_txt[:200],
                }
            )

        # 2. Modbus/TCP (502/tcp)
        modbus_ops: list[dict[str, str]] = []
        mb_seen: set[tuple[str, str, str, str, str]] = set()
        for row in ctx.run_tshark_fields(
            "modbus or mbtcp",
            ["ip.src", "ip.dst", "mbtcp.unit_id", "modbus.func_code", "modbus.reference_num", "modbus.word_cnt"],
        ):
            src, dst, unit_id, fcode, ref_num, word_cnt = row
            if not fcode:
                continue
            sig = (src, dst, unit_id, fcode, ref_num)
            if sig in mb_seen:
                continue
            mb_seen.add(sig)
            modbus_ops.append(
                {
                    "src_ip": src,
                    "dst_ip": dst,
                    "unit_id": unit_id,
                    "func_code": fcode,
                    "func_name": MODBUS_FUNC_NAMES.get(fcode, f"FC {fcode}"),
                    "reference_addr": ref_num,
                    "word_count": word_cnt,
                }
            )

        # 3. CoAP (5683/udp)
        coap_msgs: list[dict[str, str]] = []
        coap_seen: set[tuple[str, str, str]] = set()
        for row in ctx.run_tshark_fields(
            "coap",
            ["ip.src", "ip.dst", "coap.code", "coap.opt.uri_path", "coap.payload"],
        ):
            src, dst, code, uri, pay_hex = row
            if not (src and (uri or code)):
                continue
            sig = (src, dst, uri)
            if sig in coap_seen:
                continue
            coap_seen.add(sig)
            pay_txt = ""
            if pay_hex:
                raw = hex_to_bytes_safe(pay_hex)
                pay_txt = (try_decode_ascii(raw, 0.7) if raw else None) or pay_hex[:80]
            coap_msgs.append({"src_ip": src, "dst_ip": dst, "code": code, "uri_path": uri, "payload": pay_txt})

        # 4. BACnet (47808/udp)
        bacnet_rows = ctx.run_tshark_fields("bacnet or bacapp", ["ip.src", "ip.dst", "bacapp.objectType"])
        bacnet_summary = [
            {"src_ip": r[0], "dst_ip": r[1], "object_type": r[2]}
            for r in bacnet_rows[:30]
            if r[0]
        ]

        # 5. UPnP Device Description Locations aus SSDP
        upnp_urls: list[dict[str, str]] = []
        upnp_seen: set[str] = set()
        for row in ctx.run_tshark_fields("ssdp and http.location", ["ip.src", "http.location", "http.server"]):
            src, loc, srv = row
            if loc and loc not in upnp_seen:
                upnp_seen.add(loc)
                upnp_urls.append({"src_ip": src, "location_url": loc, "server": srv})

        # 6. TP-Link SmartHome (UDP 9999 — häufig in WLAN-/IoT-Netzen beobachtet)
        tplink_events: list[dict[str, str]] = []
        tp_seen: set[tuple[str, str]] = set()
        for row in ctx.run_tshark_fields("tplink-smarthome or udp.port == 9999", ["ip.src", "ip.dst", "udp.length"]):
            src, dst, ulen = row
            sig = (src, dst)
            if src and sig not in tp_seen:
                tp_seen.add(sig)
                tplink_events.append({"src_ip": src, "dst_ip": dst, "length": ulen})

        total = (
            len(mqtt_msgs)
            + len(modbus_ops)
            + len(coap_msgs)
            + len(bacnet_summary)
            + len(upnp_urls)
            + len(tplink_events)
        )
        return {
            "total_findings": total,
            "mqtt": mqtt_msgs[:100],
            "modbus": modbus_ops[:100],
            "coap": coap_msgs[:50],
            "bacnet": bacnet_summary,
            "upnp_locations": upnp_urls[:50],
            "tplink_smarthome": tplink_events[:50],
        }
