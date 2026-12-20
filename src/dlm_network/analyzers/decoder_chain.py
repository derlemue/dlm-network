"""CTF-Analyzer-Plugin: Mehrstufiger Auto-Decoder (URL, Base64/32, Hex, Gzip/Zlib, ROT13 & XOR-Crib) (dlm-network v5).

Durchsucht Paket-Payloads und HTTP-/DNS-Felder nach verschachtelten CTF-Kodierungen
und rekonstruiert automatisch versteckte Flag-/Indikator-Strings (inkl. Single-Byte-XOR
über bekannte Flag-Cribs wie `flag{`, `CTF{`, `HTB{`, `THM{`).
"""

from __future__ import annotations

import base64
import codecs
import gzip
import re
import zlib
from typing import Any
from urllib.parse import unquote

from dlm_network.analyzers import AnalysisContext, BaseAnalyzer
from dlm_network.utils import try_decode_ascii

FLAG_CRIBS = (b"flag{", b"CTF{", b"HTB{", b"THM{", b"picoCTF{")


def decode_chain_candidate(raw_text: str, flag_regexes: list[re.Pattern[str]], max_depth: int = 3) -> list[dict[str, str]]:
    """Versucht rekursiv URL-, Hex-, Base64-, Base32-, Gzip/Zlib- und ROT13-Dekodierungen bis `max_depth`."""
    found: list[dict[str, str]] = []
    seen_vals: set[str] = set()

    def _check_match(txt: str, chain: list[str]) -> None:
        if not chain or not txt:
            return
        for rx in flag_regexes:
            for m in rx.finditer(txt):
                val = m.group(0)
                if val not in seen_vals:
                    seen_vals.add(val)
                    found.append({"decoded": val, "chain": " -> ".join(chain)})

    def _step(cur: str, chain: list[str], depth: int) -> None:
        if depth > max_depth or not cur or len(cur) > 4096:
            return

        # 1. URL-Decode
        if "%" in cur:
            uq = unquote(cur)
            if uq != cur:
                _check_match(uq, chain + ["url"])
                _step(uq, chain + ["url"], depth + 1)

        # 2. ROT13 (nur wenn noch kein Match und typisches Muster wie synt{ / PGS{)
        if any(tok in cur for tok in ("synt{", "PGS{", "UGO{", "GUZ{", "cvpbPGS{")):
            r13 = codecs.decode(cur, "rot_13")
            _check_match(r13, chain + ["rot13"])

        compact = cur.strip()

        # 3. Hex -> ASCII oder Gzip/Zlib
        if len(compact) >= 12 and len(compact) % 2 == 0 and re.fullmatch(r"[0-9a-fA-F]+", compact):
            try:
                raw_b = bytes.fromhex(compact)
                txt = try_decode_ascii(raw_b, 0.8)
                if txt:
                    _check_match(txt, chain + ["hex"])
                    _step(txt, chain + ["hex"], depth + 1)
                elif raw_b[:2] == b"\x1f\x8b":
                    gz_txt = try_decode_ascii(gzip.decompress(raw_b), 0.8)
                    if gz_txt:
                        _check_match(gz_txt, chain + ["hex", "gzip"])
                elif raw_b[:1] == b"\x78":
                    zl_txt = try_decode_ascii(zlib.decompress(raw_b), 0.8)
                    if zl_txt:
                        _check_match(zl_txt, chain + ["hex", "zlib"])
            except Exception:  # noqa: BLE001
                pass

        # 4. Base64 -> ASCII oder Gzip/Zlib
        if len(compact) >= 12 and re.fullmatch(r"[A-Za-z0-9+/_-]+={0,2}", compact):
            padded = compact + "=" * ((4 - len(compact) % 4) % 4)
            try:
                raw_b = base64.urlsafe_b64decode(padded.replace("+", "-").replace("/", "_"))
                txt = try_decode_ascii(raw_b, 0.8)
                if txt and txt != cur:
                    _check_match(txt, chain + ["base64"])
                    _step(txt, chain + ["base64"], depth + 1)
                elif raw_b[:2] == b"\x1f\x8b":
                    gz_txt = try_decode_ascii(gzip.decompress(raw_b), 0.8)
                    if gz_txt:
                        _check_match(gz_txt, chain + ["base64", "gzip"])
                elif raw_b[:1] == b"\x78":
                    zl_txt = try_decode_ascii(zlib.decompress(raw_b), 0.8)
                    if zl_txt:
                        _check_match(zl_txt, chain + ["base64", "zlib"])
            except Exception:  # noqa: BLE001
                pass

        # 5. Base32 -> ASCII
        up = compact.upper()
        if len(up) >= 16 and re.fullmatch(r"[A-Z2-7]+=*", up):
            padded = up + "=" * ((8 - len(up) % 8) % 8)
            try:
                raw_b = base64.b32decode(padded, casefold=True)
                txt = try_decode_ascii(raw_b, 0.8)
                if txt and txt != cur:
                    _check_match(txt, chain + ["base32"])
                    _step(txt, chain + ["base32"], depth + 1)
            except Exception:  # noqa: BLE001
                pass

    _step(raw_text, [], 0)
    return found


def single_byte_xor_crib_search(blob: bytes, flag_regexes: list[re.Pattern[str]]) -> list[dict[str, str]]:
    """Prüft einen rohen Byte-Payload (1..255) auf Single-Byte-XOR-kodierte CTF-Flags."""
    if len(blob) < 6 or len(blob) > 8192:
        return []
    hits: list[dict[str, str]] = []
    seen: set[str] = set()
    for key in range(1, 256):
        # Schneller Vorfilter: Prüfe ob XOR-transformiertes 'f'/'C'/'H'/'T'/'p' vorkommt
        if not any((crib[0] ^ key) in blob and (crib[1] ^ key) in blob for crib in FLAG_CRIBS):
            continue
        xored = bytes(b ^ key for b in blob)
        if not any(crib in xored for crib in FLAG_CRIBS):
            continue
        txt = xored.decode("ascii", errors="ignore")
        for rx in flag_regexes:
            for m in rx.finditer(txt):
                val = m.group(0)
                if val in seen:
                    continue
                # Verwirf Steuerzeichen / Binär-Rauschen aus XOR-Bruteforce auf verschlüsseltem Traffic
                if any(ord(c) < 32 or ord(c) > 126 for c in val):
                    continue
                if "{" in val and "}" in val:
                    inner = val.split("{", 1)[1].rsplit("}", 1)[0]
                    if len(inner) < 3 or (sum(1 for c in inner if c.isalnum() or c in "_-") / len(inner)) < 0.7:
                        continue
                seen.add(val)
                hits.append({"decoded": val, "chain": f"xor(0x{key:02x})"})
    return hits


class MultiStageDecoderAnalyzer(BaseAnalyzer):
    name = "decoder_chain"
    title = "Mehrstufiger CTF-Deobfuscator (URL/B64/B32/Hex/Gzip/ROT13/XOR)"
    description = "Entschlüsselt verschachtelte CTF-Kodierungen und Single-Byte-XOR-Payloads automatisch"

    def analyze(self, ctx: AnalysisContext) -> dict[str, Any]:
        compiled = []
        for pat in ctx.flag_patterns:
            try:
                compiled.append(re.compile(pat, flags=re.IGNORECASE))
            except re.error:
                continue
        if not compiled:
            return {"count": 0, "decoded_findings": []}

        findings: list[dict[str, Any]] = []
        seen: set[tuple[str, str]] = set()

        def _record(item: dict[str, str], frame: str, source: str) -> None:
            sig = (item["decoded"], item["chain"])
            if sig in seen:
                return
            seen.add(sig)
            findings.append({**item, "frame": frame, "source": source})

        try:
            from scapy.all import Raw  # type: ignore[import-untyped]

            for idx, pkt in enumerate(ctx.get_scapy_packets(), start=1):
                if not pkt.haslayer(Raw):
                    continue
                blob = bytes(pkt[Raw].load)
                if not blob:
                    continue

                # 1. Single-Byte-XOR-Crib auf rohem Payload
                for hit in single_byte_xor_crib_search(blob, compiled):
                    _record(hit, str(idx), "raw-payload")

                # 2. Gzip/Zlib direkt im Raw-Payload
                if blob[:2] == b"\x1f\x8b":
                    try:
                        txt = try_decode_ascii(gzip.decompress(blob), 0.75)
                        if txt:
                            for rx in compiled:
                                for m in rx.finditer(txt):
                                    _record({"decoded": m.group(0), "chain": "gzip"}, str(idx), "raw-payload")
                    except Exception:  # noqa: BLE001
                        pass

                # 3. Token-basierte Multi-Stage-Dekodierung auf druckbaren Runs (inkl. key=value-Werten)
                for run in re.findall(rb"[\x20-\x7e]{10,}", blob):
                    text_run = run.decode("ascii", errors="ignore")
                    candidates: list[str] = []
                    for tok in re.findall(r"[A-Za-z0-9%+/=_{}-]{10,}", text_run):
                        candidates.append(tok)
                        if "=" in tok and not tok.endswith("="):
                            rhs = tok.split("=", 1)[1]
                            if len(rhs) >= 10:
                                candidates.append(rhs)
                        elif "=" in tok and tok.index("=") < len(tok) - 2:
                            rhs = tok.split("=", 1)[1]
                            if len(rhs) >= 10:
                                candidates.append(rhs)
                    for cand in candidates:
                        for hit in decode_chain_candidate(cand, compiled):
                            _record(hit, str(idx), "raw-token")
        except Exception:  # noqa: BLE001
            pass

        return {
            "count": len(findings),
            "decoded_findings": findings[:100],
        }
