# Copyright (C) 2010-2015 Cuckoo Foundation.
# This file is part of Cuckoo Sandbox - http://www.cuckoosandbox.org
# See the file 'docs/LICENSE' for copying permission.

import hashlib

from cape_parsers.CAPE.community.DarkCloud import extract_config


def test_ad9d91d3_plaintext_smtp_port_465():
    with open(
        "tests/data/malware/ad9d91d3772402053d8c13cd861bf507901ebc66044d073533dd918451b0ab2a",
        "rb",
    ) as data:
        conf = extract_config(data.read())
    password = conf["raw"].pop("Password")
    assert hashlib.sha256(password.encode()).hexdigest() == "6e5619712a85d44e414a0d046e887e1e41c262d8bfa1f43423d96a0577dc07db"
    assert conf == {
        "CNCs": ["smtp://mail.sharayugroup.net:465"],
        "raw": {
            "Type": "SMTP",
            "Host": "mail.sharayugroup.net",
            "From Address": "servicesupport@sharayugroup.net",
            "To Address": "servicesupport@sharayugroup.net",
            "Username": "servicesupport@sharayugroup.net",
            "Port": 465,
        },
    }


def test_b25969ec_xor_smtp_without_password_or_port():
    with open(
        "tests/data/malware/b25969ec654bac567f82da096178825f2e7b89e03a9e4f7ac6ae2ae98aaa6b08",
        "rb",
    ) as data:
        conf = extract_config(data.read())
    assert conf == {
        "CNCs": ["smtp://mail.ahlada.com"],
        "raw": {
            "Type": "SMTP",
            "Host": "mail.ahlada.com",
            "From Address": "purchase.accounts@ahlada.com",
            "To Address": "purchase.accounts@ahlada.com",
        },
    }


def test_69952617_xor_telegram():
    with open(
        "tests/data/malware/69952617a3441306cc846eaa2de8202cf1f46f789b5732149333a341cd1c1042",
        "rb",
    ) as data:
        conf = extract_config(data.read())
    cnc = conf["CNCs"].pop(0)
    token = conf["raw"].pop("Telegram Token")
    chat = conf["raw"].pop("Telegram Chat ID")
    assert hashlib.sha256(cnc.encode()).hexdigest() == "72eecf933093acd72e2e4513963ce60777de6106cf43c1b5dfee96d010a8755f"
    assert hashlib.sha256(token.encode()).hexdigest() == "4872eea8924ef718fbba32b97f6d7de5be1d7350296cfe64e4183d0be1983289"
    assert hashlib.sha256(chat.encode()).hexdigest() == "ef26a2d99fd7f1c42755a856bcc7ae1acfc00a8806132e3de809bd4d6eb3ff90"
    assert conf == {"CNCs": [], "raw": {"Type": "Telegram"}}


def test_ce3a3e46_rc4_telegram():
    with open(
        "tests/data/malware/ce3a3e46ca65d779d687c7e58fb4a2eb784e5b1b4cebe33dbb2bf37cccb6f194",
        "rb",
    ) as data:
        conf = extract_config(data.read())
    cnc = conf["CNCs"].pop(0)
    token = conf["raw"].pop("Telegram Token")
    chat = conf["raw"].pop("Telegram Chat ID")
    assert hashlib.sha256(cnc.encode()).hexdigest() == "36092fee55b123b4b2f837afd03d2eafe0cbc7dda160c55e9cf53b4fa26217b8"
    assert hashlib.sha256(token.encode()).hexdigest() == "91bea7bebc6346d9673fddcc2fa5693218108e80e159c133da63db9c3ca8c1be"
    assert hashlib.sha256(chat.encode()).hexdigest() == "a8b2f4d85c9096da3418b9de5b7602d219c2feaa28e65ec5974644ba3d68aa36"
    assert conf == {"CNCs": [], "raw": {"Type": "Telegram"}}


def test_e6834818_ftp():
    with open(
        "tests/data/malware/e68348184be3f6e351e01bc8ee7912ae57c16ae29f5863c7914a04f823cdd2bf",
        "rb",
    ) as data:
        conf = extract_config(data.read())
    password = conf["raw"].pop("Password")
    assert hashlib.sha256(password.encode()).hexdigest() == "46d14a96cd5fa088b280335e470706f10611e7648c2fa5488c0d11e7338f4908"
    assert conf == {
        "CNCs": ["ftp://solar-sanat.net"],
        "raw": {
            "Type": "FTP",
            "Host": "solar-sanat.net",
            "Username": "nd@solar-sanat.net",
        },
    }


def test_0a97a720_xor_smtp():
    with open(
        "tests/data/malware/0a97a720e22bd0ea1bb3f9534f552d05f3e12e04a03d3c72920469312dcdb18c",
        "rb",
    ) as data:
        conf = extract_config(data.read())
    assert conf == {
        "CNCs": ["smtp://mail.bhagyodayacare.com"],
        "raw": {
            "Type": "SMTP",
            "Host": "mail.bhagyodayacare.com",
            "From Address": "wmbmpl.bel@bhagyodayacare.com",
            "To Address": "wmbmpl.bel@bhagyodayacare.com",
        },
    }


def test_1a0b8d65_loader_has_no_config():
    with open(
        "tests/data/malware/1a0b8d6588e7cc1f5c0d7e7cce3ede026e94059a5599b86a8ce43ececc481ebe",
        "rb",
    ) as data:
        conf = extract_config(data.read())
    assert conf == {}
