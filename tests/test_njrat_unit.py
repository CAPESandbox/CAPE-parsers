import base64
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

from cape_parsers.CAPE.community import Njrat


def _il_ldstr_stsfld(string_idx: int, field_idx: int) -> bytes:
    return b"\x72" + string_idx.to_bytes(3, "little") + b"\x70\x80" + field_idx.to_bytes(3, "little") + b"\x04"


def test_njrat_non_pe_returns_empty():
    data = b"NOT_A_PE" + _il_ldstr_stsfld(1, 1)
    assert Njrat.extract_config(data) == {}


def test_njrat_non_dotnet_pe_returns_empty_and_closes():
    fake_pe = MagicMock()
    fake_pe.net = None
    data = b"MZ" + _il_ldstr_stsfld(1, 1)
    with patch.object(Njrat.dnfile, "dnPE", return_value=fake_pe):
        assert Njrat.extract_config(data) == {}
    fake_pe.close.assert_called_once()


def test_njrat_missing_mdtables_or_user_strings_returns_empty():
    for net in (
        SimpleNamespace(mdtables=None, user_strings=MagicMock()),
        SimpleNamespace(mdtables=SimpleNamespace(Field=None), user_strings=MagicMock()),
        SimpleNamespace(mdtables=SimpleNamespace(Field=MagicMock()), user_strings=None),
    ):
        fake_pe = MagicMock()
        fake_pe.net = net
        data = b"MZ" + _il_ldstr_stsfld(1, 1)
        with patch.object(Njrat.dnfile, "dnPE", return_value=fake_pe):
            assert Njrat.extract_config(data) == {}
        fake_pe.close.assert_called_once()


def test_njrat_skips_invalid_token_indices_and_extracts_valid_config():
    fields = {
        1: SimpleNamespace(Name="H"),
        2: SimpleNamespace(Name="P"),
        3: SimpleNamespace(Name="VN"),
        4: SimpleNamespace(Name="VR"),
    }
    strings = {
        1: SimpleNamespace(value="example.invalid"),
        2: SimpleNamespace(value="5552"),
        3: SimpleNamespace(value=base64.b64encode(b"camp01").decode()),
        4: SimpleNamespace(value="0.7d"),
    }

    class FakeFieldTable:
        def get_with_row_index(self, idx):
            if idx not in fields:
                raise IndexError("out of range")
            return fields[idx]

    class FakeUserStrings:
        def get(self, idx):
            if idx == 99:
                raise UnicodeDecodeError("utf-16", b"\xff", 0, 1, "bad")
            return strings.get(idx)

    fake_pe = MagicMock()
    fake_pe.net = SimpleNamespace(
        mdtables=SimpleNamespace(Field=FakeFieldTable()),
        user_strings=FakeUserStrings(),
    )
    data = (
        b"MZ"
        + _il_ldstr_stsfld(1, 0)      # invalid 0-based row index
        + _il_ldstr_stsfld(99, 1)     # invalid UTF-16 user string
        + _il_ldstr_stsfld(50, 1)     # missing user string (None)
        + _il_ldstr_stsfld(1, 999)    # out-of-range field row
        + _il_ldstr_stsfld(1, 1)
        + _il_ldstr_stsfld(2, 2)
        + _il_ldstr_stsfld(3, 3)
        + _il_ldstr_stsfld(4, 4)
    )
    with patch.object(Njrat.dnfile, "dnPE", return_value=fake_pe):
        conf = Njrat.extract_config(data)

    assert conf == {
        "CNCs": ["tcp://example.invalid:5552"],
        "campaign": "camp01",
        "version": "0.7d",
    }
    fake_pe.close.assert_called_once()
