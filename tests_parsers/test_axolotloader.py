import hashlib
import os
import struct
import pytest

from cape_parsers.CAPE.core.AxolotLoader import decode_payload, decrypt_body, extract_config, extract_network

SAMPLE_PATH = "tests/data/malware/906035b6092b2ce1290c566f590e88f1b960b25c6d987f46a3d99cca5b05ee9d"


@pytest.mark.skipif(not os.path.exists(SAMPLE_PATH), reason="Missed file")
def test_axolotloader():
    with open(SAMPLE_PATH, "rb") as data:
        conf = extract_config(data.read())
        conf["dump_files"]["payload"] = hashlib.sha256(conf["dump_files"]["payload"]).hexdigest()
        assert conf == {
            "CNCs": ["https://www.digitalpoint.com:443/members/documentpublisher.1139897/"],
            "campaign": "30af8bb5-c090-4acf-bb56-57ff09ca98c3",
            "raw": {"init_uri": "/api/init/30af8bb5-c090-4acf-bb56-57ff09ca98c3", "deaddrop_marker": "-=("},
            "cryptokey": "7773795261585749",
            "cryptokey_type": "XOR",
            "dump_files": {"payload": "6d17a9b9c75d89f9ff40f2b081fd193dd8591347a2a367ca369ef1e19d6dc15a"},
        }


# Standalone wordlist files dropped next to a trojanized Qt5Core.dll
WORDLIST_SAMPLES = [
    (
        "tests/data/malware/9afd78c60312af466b221d697dff4324bc9553029b2773035b4961bd534a6324",
        "https://www.webmastersun.com:443/members/mile1mi11ller.185129/",
        "84ad4402-77d8-4fc0-ac74-c25692ebe1f5",
        "624a474870736549",
        "0503555fe6c760602c482363a33c10d32b74cacf3257d1ee2d7ed4a1fab5b95f",
    ),
    (
        "tests/data/malware/4217555781db02ca8a467071380a0b3239d63a090bcf088d139c132510016edc",
        "https://www.webmastersun.com:443/members/joseph-gordon.170884/",
        None,
        "767642494858616d",
        "b827ffdb47e15590c4ae74e91c2316d00aa121fcbc0883a56a6e5bd58d455235",
    ),
    (
        "tests/data/malware/636d613c9e11b566d697e8ccab859dc5b923071babe0b64969f732bdfac00404",
        "https://www.webmastersun.com:443/members/mile1mi11ller.185129/",
        "a30cec73-1484-4b7a-89cf-511c062749ad",
        "71686b524e53436c",
        "46968597635b5b3e32857270b041b85687e02ff89e6e07102a00d37170327bb2",
    ),
]


def wordlist_config(cnc, campaign, key, payload_sha256):
    conf = {"CNCs": [cnc]}
    if campaign:
        conf["campaign"] = campaign
        conf["raw"] = {"payload_uri": f"/photo/{campaign}.bmp", "deaddrop_marker": "[[...]]"}
    conf.update({"cryptokey": key, "cryptokey_type": "XOR", "dump_files": {"payload": payload_sha256}})
    return conf


@pytest.mark.parametrize("path, cnc, campaign, key, payload_sha256", WORDLIST_SAMPLES)
def test_axolotloader_wordlist_file(path, cnc, campaign, key, payload_sha256):
    if not os.path.exists(path):
        pytest.skip("Missed file")
    with open(path, "rb") as data:
        conf = extract_config(data.read())
        conf["dump_files"]["payload"] = hashlib.sha256(conf["dump_files"]["payload"]).hexdigest()
        assert conf == wordlist_config(cnc, campaign, key, payload_sha256)


@pytest.mark.parametrize("ran_stub", [False, True])
@pytest.mark.parametrize("path, cnc, campaign, key, payload_sha256", WORDLIST_SAMPLES)
def test_axolotloader_loader_buffer_dump(path, cnc, campaign, key, payload_sha256, ran_stub):
    """A dump of the loader's buffer: the stage decoded in place over the stream, between the alphabet and leftover words."""
    if not os.path.exists(path):
        pytest.skip("Missed file")
    with open(path, "rb") as data:
        blob = data.read()
    stage = decode_payload([word for word in blob.split(b"\x00") if word])
    if ran_stub:
        stage = decrypt_body(stage)
    start = blob.index(b"\x00\x00")
    while blob[start] == 0:
        start += 1
    conf = extract_config(blob[:start] + stage + blob[start + len(stage):])
    conf["dump_files"]["payload"] = hashlib.sha256(conf["dump_files"]["payload"]).hexdigest()
    assert conf == wordlist_config(cnc, campaign, key, payload_sha256)


WININET_CONFIG = {
    "CNCs": ["https://bloganimals.com:443/api/init/34c17f3b-af3e-466d-b4f5-8d77462ec9a6"],
    "campaign": "34c17f3b-af3e-466d-b4f5-8d77462ec9a6",
    "raw": {"init_uri": "/api/init/34c17f3b-af3e-466d-b4f5-8d77462ec9a6"},
}


def test_axolotloader_wininet_config_block():
    """WinINet builds: host, NUL padding, the port as a qword, then the init URI."""
    block = b"bloganimals.com\x00" + struct.pack("<Q", 443) + b"/api/init/34c17f3b-af3e-466d-b4f5-8d77462ec9a6\x00"
    assert extract_network(b"WinExec\x00" + b"\x00" * 8 + block) == WININET_CONFIG


# The plain-PE final stage of a WinINet build, dumped by CAPE as its own payload
WININET_SAMPLE_PATH = "tests/data/malware/a593ae6cf2e3c1f5e20094963ec50fc619cf3a1fd8d773371aa4982d9b88864c"


@pytest.mark.skipif(not os.path.exists(WININET_SAMPLE_PATH), reason="Missed file")
def test_axolotloader_wininet_payload():
    with open(WININET_SAMPLE_PATH, "rb") as data:
        assert extract_config(data.read()) == WININET_CONFIG
