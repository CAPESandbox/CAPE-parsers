import struct

from Cryptodome.Cipher import ARC4

from cape_parsers.CAPE.community import DarkCloud


def _make_minimal_pe(*, pe32_plus: bool = False) -> bytes:
    """Build a minimal PE32 or PE32+ header sufficient for pefile.PE(fast_load=True)."""
    e_lfanew = 0x80
    dos = bytearray(e_lfanew)
    dos[0:2] = b"MZ"
    struct.pack_into("<I", dos, 0x3C, e_lfanew)

    sig = b"PE\x00\x00"
    if pe32_plus:
        machine = 0x8664
        opt_size = 0xF0
        opt = bytearray(opt_size)
        struct.pack_into("<H", opt, 0, 0x20B)  # PE32+
        struct.pack_into("<Q", opt, 24, 0x140000000)  # ImageBase
        struct.pack_into("<I", opt, 32, 0x1000)  # SectionAlignment
        struct.pack_into("<I", opt, 36, 0x200)  # FileAlignment
        struct.pack_into("<I", opt, 56, 0x2000)  # SizeOfImage
        struct.pack_into("<I", opt, 60, 0x200)  # SizeOfHeaders
        struct.pack_into("<I", opt, 108, 16)  # NumberOfRvaAndSizes
    else:
        machine = 0x14C
        opt_size = 0xE0
        opt = bytearray(opt_size)
        struct.pack_into("<H", opt, 0, 0x10B)  # PE32
        struct.pack_into("<I", opt, 28, 0x400000)  # ImageBase
        struct.pack_into("<I", opt, 32, 0x1000)  # SectionAlignment
        struct.pack_into("<I", opt, 36, 0x200)  # FileAlignment
        struct.pack_into("<I", opt, 56, 0x2000)  # SizeOfImage
        struct.pack_into("<I", opt, 60, 0x200)  # SizeOfHeaders
        struct.pack_into("<I", opt, 92, 16)  # NumberOfRvaAndSizes

    coff = struct.pack("<HHIIIHH", machine, 1, 0, 0, 0, opt_size, 0x102)
    sec = bytearray(40)
    sec[0:5] = b".text"
    struct.pack_into("<IIII", sec, 8, 0x200, 0x1000, 0x200, 0x200)
    struct.pack_into("<I", sec, 36, 0x60000020)

    hdr = bytes(dos) + sig + coff + bytes(opt) + bytes(sec)
    hdr = hdr.ljust(0x200, b"\x00")
    return hdr + b"\x00" * 0x200


def test_non_pe_and_pe32_plus_return_empty():
    assert DarkCloud.extract_config(b"") == {}
    assert DarkCloud.extract_config(b"not a pe" * 20) == {}
    assert DarkCloud.extract_config(_make_minimal_pe(pe32_plus=True)) == {}
    assert DarkCloud.extract_config(_make_minimal_pe(pe32_plus=False)) == {}


def test_ref_map_single_pass_and_64bit_va_guard():
    # Executable section at VA 0x401000, raw 0x0, size 32
    target_va = 0x402000
    code = b"\x90\x68" + struct.pack("<I", target_va) + b"\xba" + struct.pack("<I", target_va) + b"\x90" * 16
    sections = [
        (0x401000, 0, len(code), True),
        (0x402000, len(code), 0x100, False),
        (0x140002000, len(code) + 0x100, 0x100, False),
    ]
    data = code + b"\x00" * 0x200
    refs = DarkCloud._ref_map(data, sections, [(len(code), "a"), (len(code) + 0x100, "b")])
    assert refs[len(code)] == [0x401001, 0x401006]
    assert refs[len(code) + 0x100] == []


def test_extract_gate_has_no_top_level_config_url_type():
    strings = [(100, "@GateUrl"), (140, "https://evil.example/gate.php")]
    conf = DarkCloud._extract_gate(strings)
    assert conf == {
        "CNCs": ["https://evil.example/gate.php"],
        "raw": {"Type": "HTTP", "Gate URL": "https://evil.example/gate.php"},
    }
    assert "config_url_type" not in conf


def test_extract_telegram_rc4_with_arc4():
    token = "123456789:ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghi"
    chat = "-1001234567890"
    key = "SecretKey"
    token_hex = ARC4.new(key.encode("latin-1")).encrypt(token.encode("ascii")).hex().upper()
    chat_hex = ARC4.new(key.encode("latin-1")).encrypt(chat.encode("ascii")).hex().upper()

    # Build data section with marker + UTF-16LE strings
    blob = bytearray(DarkCloud.DARKCLOUD_MARKER_BYTES + b"\x00\x00")
    off_token = len(blob)
    blob += token_hex.encode("utf-16-le") + b"\x00\x00"
    off_key = len(blob)
    blob += key.encode("utf-16-le") + b"\x00\x00"
    off_chat = len(blob)
    blob += chat_hex.encode("utf-16-le") + b"\x00\x00"

    code_base = 0x401000
    data_base = 0x402000
    # Code pushes token, key, chat in order
    code = (
        b"\x68"
        + struct.pack("<I", data_base + off_token)
        + b"\x68"
        + struct.pack("<I", data_base + off_key)
        + b"\x68"
        + struct.pack("<I", data_base + off_chat)
        + b"\x90" * 16
    )
    data = code + bytes(blob)
    sections = [
        (code_base, 0, len(code), True),
        (data_base, len(code), len(blob), False),
    ]
    strings = DarkCloud._wide_strings(data)
    conf = DarkCloud._extract_telegram_rc4(strings, data, sections)
    assert conf == {
        "CNCs": [f"https://api.telegram.org/bot{token}/sendMessage?chat_id={chat}"],
        "raw": {"Type": "Telegram", "Telegram Token": token, "Telegram Chat ID": chat},
    }


def test_extract_xor_config_lowercase_msvbvm60():
    def xor_enc(plain: str, key: str) -> str:
        kb = key.encode("latin-1")
        return bytes(b ^ kb[(i + 1) % len(kb)] for i, b in enumerate(plain.encode("latin-1"))).hex().upper()

    email = "user@example.org"
    host = "mail.example.org"
    key = "XorKey123"
    email_hex = xor_enc(email, key)
    host_hex = xor_enc(host, key)

    blob = bytearray(b"msvbvm60.dll\x00" + "DC-Creds".encode("utf-16-le") + b"\x00\x00")
    off_email = len(blob)
    blob += email_hex.encode("utf-16-le") + b"\x00\x00"
    off_key = len(blob)
    blob += key.encode("utf-16-le") + b"\x00\x00"
    off_host = len(blob)
    blob += host_hex.encode("utf-16-le") + b"\x00\x00"

    code_base = 0x401000
    data_base = 0x402000
    code = (
        b"\x68"
        + struct.pack("<I", data_base + off_email)
        + b"\x68"
        + struct.pack("<I", data_base + off_key)
        + b"\x68"
        + struct.pack("<I", data_base + off_host)
        + b"\x90" * 16
    )
    data = code + bytes(blob)
    sections = [
        (code_base, 0, len(code), True),
        (data_base, len(code), len(blob), False),
    ]
    strings = DarkCloud._wide_strings(data)
    conf = DarkCloud._extract_xor_config(data, sections, strings)
    assert conf == {
        "CNCs": [f"smtp://{host}"],
        "raw": {"Type": "SMTP", "Host": host, "From Address": email},
    }


def test_find_port_requires_push_after_mov():
    # push [ebp-0x10] BEFORE mov dword ptr [ebp-0x10], 587 should NOT match
    before = b"\xff\x75\xf0\xc7\x45\xf0" + struct.pack("<I", 587) + b"\x90" * 16
    assert DarkCloud._find_port(before, 0) is None

    # mov dword ptr [ebp-0x10], 587 followed by push [ebp-0x10] SHOULD match
    after = b"\xc7\x45\xf0" + struct.pack("<I", 587) + b"\xff\x75\xf0" + b"\x90" * 16
    assert DarkCloud._find_port(after, 0) == 587


def test_merge_deduplicates_multi_way_types():
    a = {"CNCs": ["smtp://mail.example.org"], "raw": {"Type": "SMTP", "Host": "mail.example.org"}}
    b = {"CNCs": ["ftp://ftp.example.org"], "raw": {"Type": "FTP", "Host": "ftp.example.org"}}
    c = {"CNCs": ["https://evil.example/gate"], "raw": {"Type": "SMTP", "Gate URL": "https://evil.example/gate"}}
    merged = DarkCloud._merge(DarkCloud._merge(a, b), c)
    assert merged["raw"]["Type"] == "SMTP,FTP"
    assert merged["CNCs"] == ["smtp://mail.example.org", "ftp://ftp.example.org", "https://evil.example/gate"]
