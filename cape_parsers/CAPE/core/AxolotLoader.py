# Copyright (C) 2026
# This program is free software: you can redistribute it and/or modify
# it under the terms of the GNU General Public License as published by
# the Free Software Foundation, either version 3 of the License, or
# (at your option) any later version.
#
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU General Public License for more details.
#
# You should have received a copy of the GNU General Public License
# along with this program.  If not, see <http://www.gnu.org/licenses/>.

import logging
import re
import struct

import pefile

DESCRIPTION = "AxolotLoader payload dumper."
AUTHOR = "enzok"

log = logging.getLogger(__name__)

MIN_WORD_LEN = 3
COVERAGE_THRESHOLD = 0.70
STREAM_SEP = b"\x00\x00"
STREAM_PROBE_LEN = 256
WORD_RUN_MIN = 16
WORD_NUL_RE = re.compile(rb"[A-Za-z0-9]{%d,}\x00" % MIN_WORD_LEN)

# lea r8, [rip+start] / lea r9, [rip+end] / mov rsi, key
# xor [r8], rsi / add r8, 8 / cmp r8, r9 / jb
XOR_STUB_RE = re.compile(
    rb"\x4c\x8d\x05(....)\x4c\x8d\x0d(....)\x48\xbe(.{8})"
    rb"\x49\x31\x30\x49\x83\xc0\x08\x4d\x39\xc8\x72",
    re.DOTALL,
)

# mov r15, imm64 / mov rbx, imm64 / mov rcx, key -- the loader patches the first two
# and runs the XOR itself, from the key up to a bound it keeps to itself
KEY_HEADER_RE = re.compile(rb"\x49\xbf.{8}\x48\xbb.{8}\x48\xb9(.{8})", re.DOTALL)

HTTPS_PORT = 443
MIN_PORT = 80

# call over the string, so the return address is a pointer to it
HOST_RE = re.compile(rb"\xe8(.)\x00\x00\x00([a-z0-9][a-z0-9.\-]{3,62}\.[a-z]{2,12})\x00", re.DOTALL)
URI_RE = re.compile(rb"(/[A-Za-z0-9._~/\-]{3,120})\x00")
INIT_URI_RE = re.compile(rb"/api/init/([0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12})")
GUID_RE = re.compile(rb"[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}")
# mov r8, port / xor r9, r9 -- WinHttpConnect's nServerPort and its reserved argument
PORT_RE = re.compile(rb"\x49\xc7\xc0(....)\x4d\x31\xc9", re.DOTALL)
# cmp word [rax], ".." / cmp byte [rax+2], "." -- the scan for the dead drop's marker
MARKER_RE = re.compile(rb"\x66\x81\x38(..).{0,8}?\x80\x78\x02(.)", re.DOTALL)
# WinINet builds keep the endpoint as a data block: host, NUL padding, the port as a qword,
# then the init URI
CONFIG_BLOCK_RE = re.compile(
    rb"([a-z0-9][a-z0-9.\-]{3,62}\.[a-z]{2,12})\x00+(..)\x00{6}(/api/init/[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12})\x00",
    re.DOTALL,
)


def iter_resources(pe, data: bytes):
    """Yield the raw bytes of every resource leaf, at any tree depth.

    Reads through get_offset_from_rva into the original buffer rather than
    get_memory_mapped_image, which zero-fills any section it considers bogus
    (e.g. one whose raw data runs past EOF) and would hide the payload.
    """
    if not hasattr(pe, "DIRECTORY_ENTRY_RESOURCE"):
        return

    stack = list(pe.DIRECTORY_ENTRY_RESOURCE.entries)

    while stack:
        entry = stack.pop()

        if hasattr(entry, "directory"):
            stack.extend(entry.directory.entries)
            continue

        if not hasattr(entry, "data"):
            continue

        try:
            offset = pe.get_offset_from_rva(entry.data.struct.OffsetToData)
        except Exception:
            continue

        yield data[offset: offset + entry.data.struct.Size]


def looks_like_wordlist(raw: bytes):
    if not raw:
        return False

    covered = sum(len(match) for match in WORD_NUL_RE.findall(raw))

    return covered / len(raw) >= COVERAGE_THRESHOLD


def decode_payload(words):
    """
    Turns the wordlist back into the hidden binary data.

    The first 256 different words are just a decoder ring: the 1st new word
    means byte 0, the 2nd new word means byte 1, and so on up to byte 255.

    After that, every word is looked up in that ring: if it matches one of
    those 256 words exactly, its byte value gets written out. If it doesn't
    match (it's a decoy word with extra letters/numbers tacked on), it's
    skipped -- it was only there as padding.
    """
    alphabet = {}
    i = 0
    n = len(words)

    while i < n and len(alphabet) < 256:
        alphabet.setdefault(words[i], len(alphabet))
        i += 1

    return bytes(alphabet[word] for word in words[i:] if word in alphabet)


def carve_decoded_stream(raw: bytes, stream: bytes):
    """Return the payload the loader already decoded over the front of the stream.

    Decoding happens in place: one output byte lands at the head of the encoded
    stream for every fixed-width word consumed from further along it. In a memory
    dump taken afterwards that output is sitting at the stream start and the words
    encoding the leading payload bytes are gone, so the length can no longer come
    from the decode and is taken from the stream geometry instead.
    """
    stride = len(raw.split(b"\x00", 1)[0]) + 1

    return stream[: (len(stream) + 1) // stride]


def decode_section_stream(alphabet, data: bytes):
    """Return the payload from an encoded stream that lives outside the wordlist.

    Later builds leave only the alphabet in the resource and give the encoded stream
    a section of its own, where there is no wordlist around it to say where it
    starts. Every entry is one alphabet word plus its separator, so a run of them is
    found by that shape and then walked at its own stride -- on past the run, since
    the separator of the last word is overwritten by whatever follows it.

    The alphabet itself reads as such a run, and so does the tail a stream that has
    already been decoded over leaves behind, so a candidate only counts once its
    self-decrypting stub is there to vouch for it. The stub's bounds are relative to
    where they sit, which is what lets that leftover tail still pass: it is the end
    of the payload, short its overwritten head, and describes itself as much.
    """
    stride = len(next(iter(alphabet))) + 1
    run_re = re.compile(rb"(?:[A-Za-z0-9]{%d}\x00){%d,}" % (stride - 1, WORD_RUN_MIN))

    for match in run_re.finditer(data):
        offset = match.start()
        payload = bytearray()

        while data[offset: offset + stride - 1] in alphabet:
            payload.append(alphabet[data[offset: offset + stride - 1]])
            offset += stride

        if parse_xor_stub(bytes(payload)):
            return bytes(payload)

    return b""


def parse_xor_stub(payload: bytes):
    """Return (key, start, end) for the payload's self-decrypting XOR stub.

    The stub carries everything needed to undo the pass: the key as a mov
    immediate, the bounds as rip-relative leas. It sits in the payload's plaintext
    head, so it reads the same whether or not the body has been decrypted yet.
    """
    match = XOR_STUB_RE.search(payload)
    if not match:
        return None

    start = match.start(1) + 4 + struct.unpack("<i", match.group(1))[0]
    end = match.start(2) + 4 + struct.unpack("<i", match.group(2))[0]

    if not 0 <= start < end <= len(payload):
        log.error("XOR stub bounds outside payload: %#x-%#x of %#x", start, end, len(payload))
        return None

    return match.group(3), start, end


def parse_key_header(payload: bytes):
    """Return (key, start, end) for a payload whose XOR pass the loader runs.

    The pass starts at the key itself, so the loader's first round zeroes it: a
    zero key means the body is already plaintext. The end bound is a constant in
    the loader, not in the payload; the plaintext data block that follows the code
    begins with zero fill, which never survives the XOR, so its first zero run
    marks where the encrypted code ends.
    """
    match = KEY_HEADER_RE.match(payload)
    if not match or not any(match.group(1)):
        return None

    end = payload.find(b"\x00" * 8, match.end(1))

    return match.group(1), match.start(1), end if end >= 0 else len(payload)


def decrypt_body(payload: bytes):
    """Undo the payload's own 8-byte XOR pass over its body.

    A payload carved out of a memory dump has already run this itself, which the
    key left standing where the body's zero fill was gives away.
    """
    stub = parse_xor_stub(payload)
    if not stub:
        header = parse_key_header(payload)
        if not header:
            return payload

        # Leave the key itself in place so it can still be reported.
        key, start, end = header
        body = bytes(byte ^ key[i % len(key)] for i, byte in enumerate(payload[start:end]))

        return payload[:start] + key + body[len(key):] + payload[end:]

    key, start, end = stub

    if key * 2 not in payload[start:end]:
        return payload

    body = bytes(byte ^ key[i % len(key)] for i, byte in enumerate(payload[start:end]))

    return payload[:start] + body + payload[end:]


def extract_network(payload: bytes):
    """Config for the dead-drop rendezvous the loader uses to reach its real C2.

    It fetches a page on a legitimate forum, pulls the C2 out of a marker-delimited
    blob on it, then talks to that host under the init URI -- so the drop is the only
    endpoint whose host is known without running the sample, and the init URI is
    reported on its own rather than hung off a host it never belonged to.
    """
    config = {}

    block = CONFIG_BLOCK_RE.search(payload)
    if block:
        port = struct.unpack("<H", block.group(2))[0]
        scheme = "https" if port == HTTPS_PORT else "http"
        config["CNCs"] = ["%s://%s:%d%s" % (scheme, block.group(1).decode(), port, block.group(3).decode())]

    hosts = [
        match.group(2)
        for match in HOST_RE.finditer(payload)
        if match.group(1)[0] == len(match.group(2)) + 1 and not match.group(2).endswith(b".dll")
    ]
    ports = [
        port
        for (port,) in (struct.unpack("<I", match.group(1)) for match in PORT_RE.finditer(payload))
        if MIN_PORT <= port <= 0xFFFF
    ]
    init = INIT_URI_RE.search(payload)
    drops = [match.group(1) for match in URI_RE.finditer(payload) if not init or match.group(1) != init.group(0)]

    if hosts and ports and drops and "CNCs" not in config:
        scheme = "https" if ports[0] == HTTPS_PORT else "http"
        config["CNCs"] = ["%s://%s:%d%s" % (scheme, hosts[0].decode(), ports[0], drops[0].decode())]

    raw = {}

    if init:
        config["campaign"] = init.group(1).decode()
        raw["init_uri"] = init.group(0).decode()
    else:
        # Later builds drop the init URI and carry the campaign GUID on its own.
        guid = GUID_RE.search(payload)
        if guid:
            config["campaign"] = guid.group(0).decode()

    marker = MARKER_RE.search(payload)
    if marker:
        raw["deaddrop_marker"] = (marker.group(1) + marker.group(2)).decode(errors="replace")

    if raw:
        config["raw"] = raw

    return config


def extract_payload(data: bytes):
    payload = b""
    alphabet = {}

    # Later builds drop the wordlist as a file of its own next to the sideloaded DLL, and
    # decode it in place in a heap buffer, which a memory capture catches with only the
    # alphabet at its head still reading as words.
    if data[:2] != b"MZ" and looks_like_wordlist(data[:STREAM_PROBE_LEN]):
        raws = [data]
    else:
        pe = pefile.PE(data=data, fast_load=True)
        pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_RESOURCE"]])
        raws = (raw for raw in iter_resources(pe, data) if looks_like_wordlist(raw))

    for raw in raws:
        words = [word for word in raw.split(b"\x00") if word]
        alphabet = {word: value for value, word in enumerate(list(dict.fromkeys(words))[:256])}

        # An empty word separates the alphabet and its padding from the encoded stream.
        stream = raw.partition(STREAM_SEP)[2]

        if stream and not looks_like_wordlist(stream[:STREAM_PROBE_LEN]):
            decoded = carve_decoded_stream(raw, stream)
        else:
            decoded = decode_payload(words)

        if len(decoded) > len(payload):
            payload = decoded

    # A resource left holding nothing but the alphabet has had its stream moved out.
    if not payload and alphabet:
        payload = decode_section_stream(alphabet, data)

    return decrypt_body(payload)


def extract_config(data: bytes):
    config = {}

    try:
        payload = extract_payload(data)
    except Exception as e:
        log.error("Failed to extract payload: %s", e)
        return config

    if payload:
        config.update(extract_network(payload))
        stub = parse_xor_stub(payload) or parse_key_header(payload)
        if stub:
            config["cryptokey"] = stub[0].hex()
            config["cryptokey_type"] = "XOR"

        config["dump_files"] = {"payload": payload}
    else:
        # The WinINet build's final stage is a plain PE that CAPE dumps on its own.
        config.update(extract_network(data))
    return config


if __name__ == "__main__":
    import sys

    with open(sys.argv[1], "rb") as f:
        conf = extract_config(f.read())

    for name, payload in conf.pop("dump_files", {}).items():
        print(f"{name}: {len(payload)} bytes")

    for key, value in conf.items():
        print(f"{key}: {value}")
