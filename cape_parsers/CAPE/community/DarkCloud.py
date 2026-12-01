"""DarkCloud configuration parser.

Static extraction of the VB6 stub config blocks (SMTP, FTP, Telegram, HTTP),
plaintext, XOR, RC4, and HTTP gate layouts.  Never executes a sample; returns
``{}`` when no validated configuration is found.
"""

from __future__ import annotations

import ipaddress
import logging
import re
import struct

import pefile
from Cryptodome.Cipher import ARC4

DESCRIPTION = "DarkCloud configuration parser"
AUTHOR = "BinaryBear"

log = logging.getLogger(__name__)

DARKCLOUD_MARKER = "===============DARKCLOUD==============="
DARKCLOUD_MARKER_BYTES = DARKCLOUD_MARKER.encode("utf-16-le")

EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$")
HOST_RE = re.compile(r"^(?=.{1,253}$)(?!-)[A-Za-z0-9.-]+(?<!-)$")
TOKEN_RE = re.compile(r"^\d{6,12}:[A-Za-z0-9_-]{30,45}$")
CHAT_RE = re.compile(r"^-?\d{5,20}$")
URL_RE = re.compile(r"^https?://[^\s\"'<>]+$", re.I)
HEX_RE = re.compile(r"^[0-9A-F]+$")
WIDE_STR_RE = re.compile(rb"(?:[\x20-\x7e]\x00)+")
WIDE_STRINGS_RE = re.compile(rb"(?:[\x20-\x7e]\x00){2,}")
IMM_OP_RE = re.compile(rb"[\x68\xb8-\xbf]")
MSVBVM60_RE = re.compile(rb"msvbvm60\.dll", re.I)

# Strings that are protocol/format markers, not configuration values.
CONFIG_MARKERS = {
    "@StrFtpUser",
    "@StrFtpPass",
    "@StrFtpServer",
    "@StrReceiver",
    "@StrSmtpUser",
    "@StrSmtpPass",
    "@StrSmtpServer",
    "@StrSmtpPort",
    "@StrBotToken",
    "@ChatID",
    "@GateUrl",
}

BENIGN_HOSTS = {
    "schemas.microsoft.com",
    "www.mediacollege.com",
    "showip.net",
    "api.telegram.org",
    "www.w3.org",
    "microsoft.com",
}

# Substring markers used only for URL/gate filtering.
BENIGN_URL_MARKERS = (
    "schemas.microsoft.com",
    "www.mediacollege.com",
    "showip.net",
    "api.telegram.org",
    "www.w3.org",
    "microsoft.com",
    "mediacollege.com",
    "w3.org",
    "digicert",
    "verisign",
    "ipify",
    "ip-api",
    "ipinfo",
)

# VB6 source-line immediates for the four exfiltration blocks.
BLOCKS = {
    "SMTP": 0x0E,
    "Telegram": 0x1B,
    "FTP": 0x08,
    "HTTP": 0x17,
}

# Number of string pointers in the plaintext layout (port is a separate
# immediate for SMTP).
PLAINTEXT_FIELDS = {"SMTP": 4, "Telegram": 2, "FTP": 3, "HTTP": 1}


def _wide_strings(data: bytes) -> list[tuple[int, str]]:
    """Return (file offset, value) for printable UTF-16LE strings."""
    return [(match.start(), match.group(0).decode("utf-16-le")) for match in WIDE_STRINGS_RE.finditer(data)]


def _sections(pe: pefile.PE, data_len: int) -> list[tuple]:
    base = pe.OPTIONAL_HEADER.ImageBase
    return [
        (
            base + s.VirtualAddress,
            s.PointerToRawData,
            min(s.SizeOfRawData, max(0, data_len - s.PointerToRawData)),
            bool(s.Characteristics & 0x20000000),
        )
        for s in pe.sections
    ]


def _locate(sections: list[tuple], value: int, va_in: bool) -> int | None:
    """Map section VA->raw offset (``va_in``) or raw offset->VA."""
    for va, raw, size, _exec in sections:
        start = va if va_in else raw
        if start <= value < start + size:
            return value - start + (raw if va_in else va)
    return None


def _string_at_va(data: bytes, sections: list[tuple], va: int) -> str | None:
    offset = _locate(sections, va, True)
    if offset is None:
        return None
    match = WIDE_STR_RE.match(data, offset)
    return match.group(0).decode("utf-16-le") if match else None


def _va_of(sections: list[tuple], offset: int) -> int | None:
    return _locate(sections, offset, False)


def _is_ciphertext(value: str) -> bool:
    return bool(value) and len(value) % 2 == 0 and bool(HEX_RE.fullmatch(value))


def _xor_decrypt(cipher_hex: str, key: str) -> str:
    """Decrypt a DarkCloud XOR string (one-based key index)."""
    key_bytes = key.encode("latin-1")
    return "".join(chr(byte ^ key_bytes[(index + 1) % len(key_bytes)]) for index, byte in enumerate(bytes.fromhex(cipher_hex)))


def _valid_email(value: str) -> bool:
    if not value or not EMAIL_RE.match(value):
        return False
    domain = value.rsplit("@", 1)[1].lower()
    return domain not in BENIGN_HOSTS


def _valid_host(value: str) -> bool:
    """Accept any valid FQDN/IP; no ``mail.``/``smtp.`` prefix assumption."""
    if not value or len(value) > 253 or value.startswith(".") or value.endswith("."):
        return False
    if value.lower() in BENIGN_HOSTS or EMAIL_RE.match(value) or URL_RE.match(value):
        return False
    if value.lower().endswith((".exe", ".dll", ".ocx", ".tlb", ".js", ".vbs", ".ps1")):
        return False
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        pass
    return bool(HOST_RE.match(value) and "." in value)


def _valid_password(value: str) -> bool:
    """Only reject values that cannot be a password; do not guess complexity."""
    if not value or len(value) > 128:
        return False
    if not all(0x20 <= ord(char) <= 0x7E for char in value):
        return False
    return not EMAIL_RE.match(value)


def _find_port(data: bytes, start: int) -> int | None:
    """Return the SMTP port only when the code assigns and pushes it."""
    window = data[start : start + 0x80]
    for match in re.finditer(rb"\xc7\x45(.)(....)", window, re.S):
        disp = match.group(1)
        port = struct.unpack("<I", match.group(2))[0]
        if not 1 <= port <= 65535:
            continue
        tail = window[match.end() :]
        lea_push = rb"\x8d[\x45\x4d\x55\x5d\x65\x6d\x75\x7d]" + re.escape(disp) + rb"[\x50-\x57]"
        if re.search(lea_push, tail, re.S) or re.search(rb"\xff\x75" + re.escape(disp), tail, re.S):
            return port
    return None


def _block_pattern(line: int) -> bytes:
    """Byte pattern for one VB6 config block.

    ``cmp word ptr [ebp-?], -1`` is followed by a short/near ``jne``, the
    source-line immediate, the first string load, the VB6 string-copy call,
    and the next instruction (C7 = next line, 8D = next lea).  The pattern is
    structural: it does not depend on file offsets or string contents.
    """
    prefix = rb"(?:\x66\x83\x7d.\xff|\x66\x81\x7d....\xff\xff)"
    jump = rb"(?:\x0f.....|\x75.)"
    line_load = rb"\xc7.." + re.escape(bytes([line])) + rb"\x00\x00\x00"
    first_load = rb"\xba(....)\x8d..\xff....."
    return prefix + jump + line_load + first_load + rb"[\xc7\x8d]"


BLOCK_PATTERNS = {kind: re.compile(_block_pattern(line), re.S) for kind, line in BLOCKS.items()}


def _collect_refs(data: bytes, sections: list[tuple], start: int, limit: int) -> list[tuple[int, int, str]]:
    """Collect up to ``limit`` string pointers in the block starting at ``start``."""
    refs: list[tuple[int, int, str]] = []
    for match in re.finditer(rb"\xba(....)", data[start : start + 0x400], re.S):
        va = struct.unpack("<I", match.group(1))[0]
        value = _string_at_va(data, sections, va)
        if value:
            refs.append((start + match.start(), va, value))
        if len(refs) >= limit:
            break
    return refs


def _decode_block(kind: str, refs: list[tuple[int, int, str]], data: bytes) -> dict | None:
    """Turn one code block into a CAPE config fragment."""
    first = refs[0][2]
    if first in CONFIG_MARKERS or first.startswith("@Str"):
        return None
    needed = PLAINTEXT_FIELDS[kind]
    if len(refs) < needed:
        return None
    values = [value for _offset, _va, value in refs[:needed]]

    if kind == "SMTP":
        receiver, username, password, host = values
        port = _find_port(data, refs[3][0] + 5)
        if not (_valid_email(receiver) and _valid_email(username) and _valid_password(password) and _valid_host(host)):
            return None
        raw = {
            "Type": "SMTP",
            "Host": host,
            "From Address": username,
            "To Address": receiver,
            "Password": password,
            "Username": username,
        }
        if port is not None:
            raw["Port"] = port
        cnc = f"smtp://{host}:{port}" if port is not None else f"smtp://{host}"
        return {"CNCs": [cnc], "raw": raw}

    if kind == "FTP":
        username, password, host = values
        if not (username and _valid_password(password) and _valid_host(host)):
            return None
        return {
            "CNCs": [f"ftp://{host}"],
            "raw": {"Type": "FTP", "Host": host, "Username": username, "Password": password},
        }

    if kind == "Telegram":
        token, chat = values
        if not TOKEN_RE.match(token) or not CHAT_RE.match(chat):
            return None
        return {
            "CNCs": [f"https://api.telegram.org/bot{token}/sendMessage?chat_id={chat}"],
            "raw": {"Type": "Telegram", "Telegram Token": token, "Telegram Chat ID": chat},
        }

    url = values[0]
    if not URL_RE.match(url) or any(marker in url.lower() for marker in BENIGN_URL_MARKERS):
        return None
    return {"CNCs": [url], "raw": {"Type": "HTTP", "Gate URL": url}}


def _extract_code_blocks(data: bytes, sections: list[tuple]) -> dict:
    """Scan executable sections for the four VB6 exfiltration blocks."""
    config: dict = {}
    for kind, pattern in BLOCK_PATTERNS.items():
        limit = PLAINTEXT_FIELDS[kind]
        for _va, raw, size, executable in sections:
            if not executable:
                continue
            start = raw
            end = start + size
            for match in pattern.finditer(data, start, end):
                refs = _collect_refs(data, sections, match.start(1) - 1, limit)
                if not refs:
                    continue
                block = _decode_block(kind, refs, data)
                if block:
                    config[kind] = block
                    break
            if kind in config:
                break
    return config


def _ref_map(data: bytes, sections: list[tuple], entries: list[tuple[int, str]]) -> dict[int, list[int]]:
    """Map each string file offset to executable instruction VAs loading its VA."""
    result: dict[int, list[int]] = {}
    va_to_offsets: dict[int, list[int]] = {}
    for offset, _value in entries:
        if offset in result:
            continue
        result[offset] = []
        va = _va_of(sections, offset)
        if va is not None and 0 <= va <= 0xFFFFFFFF:
            va_to_offsets.setdefault(va, []).append(offset)
    if not va_to_offsets:
        return result
    for sec_va, raw, size, executable in sections:
        if not executable or size < 5:
            continue
        end = raw + size - 4
        for match in IMM_OP_RE.finditer(data, raw, end):
            pos = match.start()
            imm = struct.unpack_from("<I", data, pos + 1)[0]
            offsets = va_to_offsets.get(imm)
            if offsets is not None:
                ref_va = sec_va + (pos - raw)
                for offset in offsets:
                    result[offset].append(ref_va)
    return result


def _refs_in_order(first: list[int], second: list[int], window: int) -> bool:
    """True when some second ref follows a first ref within ``window`` bytes."""
    return any(0 < right - left <= window for left in first for right in second)


def _extract_xor_config(data: bytes, sections: list[tuple], strings: list[tuple[int, str]]) -> dict:
    """Find XOR-encrypted SMTP/Telegram config by code shape; omit unverified fields."""
    if not MSVBVM60_RE.search(data) or not any(marker.encode("utf-16-le") in data for marker in ("DC-KL", "DC-SC", "DC-Creds")):
        return {}
    hexes = [
        (offset, value) for offset, value in strings if 4 <= len(value) <= 512 and len(value) % 2 == 0 and _is_ciphertext(value)
    ]
    keys = [
        (offset, value)
        for offset, value in strings
        if 6 <= len(value) <= 64 and all(0x20 <= ord(char) <= 0x7E for char in value) and any(char.isalpha() for char in value)
    ]
    if not hexes or not keys:
        return {}
    refs = _ref_map(data, sections, hexes + keys)
    for first_offset, first_hex in hexes:
        if len(first_hex) < 12:
            continue
        first_refs = refs[first_offset]
        if not first_refs:
            continue
        for key_offset, key in keys:
            key_refs = refs[key_offset]
            if not key_refs:
                continue
            valid_key_refs = [key_ref for key_ref in key_refs if _refs_in_order(first_refs, [key_ref], 0x200)]
            if not valid_key_refs:
                continue
            try:
                first_plain = _xor_decrypt(first_hex, key)
            except ValueError:
                continue
            is_email = _valid_email(first_plain)
            is_token = not is_email and bool(TOKEN_RE.match(first_plain))
            if not (is_email or is_token):
                continue
            for second_offset, second_hex in hexes:
                if not _refs_in_order(valid_key_refs, refs[second_offset], 0x2000):
                    continue
                try:
                    second_plain = _xor_decrypt(second_hex, key)
                except ValueError:
                    continue
                if is_email and _valid_host(second_plain):
                    domain = first_plain.rsplit("@", 1)[1].lower()
                    host = second_plain.lower()
                    if host == domain or host.endswith("." + domain) or domain.endswith("." + host):
                        raw = {"Type": "SMTP", "Host": second_plain, "From Address": first_plain}
                        if len(first_refs) >= 2:
                            raw["To Address"] = first_plain
                        return {"CNCs": [f"smtp://{second_plain}"], "raw": raw}
                if is_token and CHAT_RE.match(second_plain):
                    return {
                        "CNCs": [f"https://api.telegram.org/bot{first_plain}/sendMessage?chat_id={second_plain}"],
                        "raw": {
                            "Type": "Telegram",
                            "Telegram Token": first_plain,
                            "Telegram Chat ID": second_plain,
                        },
                    }
    return {}


def _extract_telegram_plaintext(data: bytes, strings: list[tuple[int, str]]) -> dict:
    """Plaintext Telegram layout (marker + token/chat strings, no code block)."""
    if DARKCLOUD_MARKER_BYTES not in data:
        return {}
    tokens = [(offset, value) for offset, value in strings if TOKEN_RE.match(value)]
    if not tokens:
        return {}
    chats = [(offset, value) for offset, value in strings if CHAT_RE.match(value)]
    if not chats:
        return {}
    token_offset, token = min(tokens, key=lambda item: item[0])
    chat_offset, chat = min(chats, key=lambda item: abs(item[0] - token_offset))
    if abs(chat_offset - token_offset) > 4096:
        return {}
    return {
        "CNCs": [f"https://api.telegram.org/bot{token}/sendMessage?chat_id={chat}"],
        "raw": {"Type": "Telegram", "Telegram Token": token, "Telegram Chat ID": chat},
    }


def _extract_telegram_rc4(strings: list[tuple[int, str]], data: bytes, sections: list[tuple]) -> dict:
    """RC4 Telegram layout: token/key/chat xrefs in order; token+chat required."""
    if DARKCLOUD_MARKER_BYTES not in data:
        return {}
    hex_strings = [
        (offset, value) for offset, value in strings if 10 <= len(value) <= 116 and len(value) % 2 == 0 and _is_ciphertext(value)
    ]
    token_hexes = [(offset, value) for offset, value in hex_strings if 74 <= len(value) <= 116]
    chat_hexes = [(offset, value) for offset, value in hex_strings if 10 <= len(value) <= 42]
    keys = [(offset, value) for offset, value in strings if 6 <= len(value) <= 64 and value.isalpha()]
    if not token_hexes or not chat_hexes or not keys:
        return {}
    refs = _ref_map(data, sections, token_hexes + chat_hexes + keys)

    for hex_offset, cipher_hex in token_hexes:
        cipher = bytes.fromhex(cipher_hex)
        token_refs = refs[hex_offset]
        for key_offset, key in keys:
            if abs(hex_offset - key_offset) > 8192:
                continue
            key_refs = refs[key_offset]
            if token_refs and key_refs and not _refs_in_order(token_refs, key_refs, 0x1000):
                continue
            key_bytes = key.encode("latin-1")
            plain = ARC4.new(key_bytes).decrypt(cipher)
            if not all(32 <= byte < 127 for byte in plain):
                continue
            token = plain.decode("ascii")
            if not TOKEN_RE.match(token):
                continue
            for chat_offset, chat_hex in chat_hexes:
                if chat_offset == hex_offset:
                    continue
                chat_refs = refs[chat_offset]
                if chat_refs and key_refs and not _refs_in_order(key_refs, chat_refs, 0x1000):
                    continue
                chat_plain = ARC4.new(key_bytes).decrypt(bytes.fromhex(chat_hex))
                if not all(32 <= byte < 127 for byte in chat_plain):
                    continue
                chat = chat_plain.decode("ascii")
                if CHAT_RE.match(chat):
                    return {
                        "CNCs": [f"https://api.telegram.org/bot{token}/sendMessage?chat_id={chat}"],
                        "raw": {"Type": "Telegram", "Telegram Token": token, "Telegram Chat ID": chat},
                    }
    return {}


def _extract_gate(strings: list[tuple[int, str]]) -> dict:
    gate_offset = next((offset for offset, value in strings if value == "@GateUrl"), None)
    if gate_offset is None:
        return {}
    for offset, value in strings:
        if not (gate_offset < offset <= gate_offset + 2048) or not URL_RE.match(value):
            continue
        if any(marker in value.lower() for marker in BENIGN_URL_MARKERS):
            continue
        return {"CNCs": [value], "raw": {"Type": "HTTP", "Gate URL": value}}
    return {}


def _merge(base: dict, extra: dict) -> dict:
    if not base:
        return extra
    if not extra:
        return base
    for cnc in extra.get("CNCs", []):
        if cnc not in base.setdefault("CNCs", []):
            base["CNCs"].append(cnc)
    base_raw = base.setdefault("raw", {})
    extra_raw = dict(extra.get("raw", {}))
    base_type = base_raw.pop("Type", "")
    extra_type = extra_raw.pop("Type", "")
    for key, value in extra_raw.items():
        base_raw.setdefault(key, value)
    types = [t for value in (base_type, extra_type) if value for t in value.split(",") if t]
    if types:
        base_raw["Type"] = ",".join(dict.fromkeys(types))
    return base


def extract_config(data: bytes) -> dict:
    """Extract a validated DarkCloud configuration from a PE image.

    Returns ``{}`` for non-PE, truncated, unconfigured, or ambiguous samples.
    The function never executes the sample.
    """
    if not data or len(data) < 64 or data[:2] != b"MZ":
        return {}
    if len(data) > 64 * 1024 * 1024:
        return {}
    pe = None
    try:
        pe = pefile.PE(data=data, fast_load=True)
        if getattr(pe, "OPTIONAL_HEADER", None) is None or pe.OPTIONAL_HEADER.Magic != 0x10B:
            return {}
        sections = _sections(pe, len(data))
        strings = _wide_strings(data)

        blocks = _extract_code_blocks(data, sections)
        config: dict = {}
        for kind in ("SMTP", "FTP", "Telegram", "HTTP"):
            if kind in blocks:
                config = _merge(config, blocks[kind])
        if not blocks.get("Telegram"):
            telegram = _extract_telegram_plaintext(data, strings)
            if not telegram:
                telegram = _extract_telegram_rc4(strings, data, sections)
            config = _merge(config, telegram)
        if not blocks.get("HTTP"):
            config = _merge(config, _extract_gate(strings))
        if not config:
            config = _merge(config, _extract_xor_config(data, sections, strings))
        return config
    except Exception:
        log.debug("DarkCloud config extraction failed", exc_info=True)
        return {}
    finally:
        if pe is not None:
            pe.close()
