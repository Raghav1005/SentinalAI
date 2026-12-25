from hashlib import sha256
from unittest.mock import Mock, patch
import sys

import pytest

from app.ingestion.attack import Quarantined
from app.ingestion.windows_scan import _scan, scan_public_json
from scripts import verify_public_feed as feed
from tests.unit.test_attack_import import options


@pytest.mark.parametrize("status,result,allowed", [
    (0, 0, True), (0, 1, True), (0, 2, False), (0, 0x4000, False),
    (0, 0x8000, False), (-1, 0, False), (0, -1, False)])
def test_amsi(status, result, allowed):
    api = Mock()

    def initialize(_, ptr):
        ptr._obj.value = 10
        return 0

    def scan(context, raw, length, name, session, ptr):
        assert length == 3 and raw == b"a\x00b"
        ptr._obj.value = result
        return status

    api.AmsiInitialize.side_effect = initialize
    api.AmsiScanBuffer.side_effect = scan
    assert _scan(api, b"a\x00b") is allowed
    api.AmsiUninitialize.assert_called_once()


def test_no_context():
    api = Mock()
    api.AmsiInitialize.return_value = 0
    assert not _scan(api, b"{}")
    api.AmsiScanBuffer.assert_not_called()
    assert not scan_public_json(b"")


def test_digest_and_scan():
    raw = feed.fixture()
    pipeline = options(raw)["pipeline"]
    with patch.object(feed, "scan_public_json", return_value=False) as scan:
        with pytest.raises(Quarantined):
            feed.verify(raw, "kev", "a"*40, "0"*64, pipeline)
        scan.assert_not_called()
        with pytest.raises(Quarantined):
            feed.verify(raw, "kev", "a"*40, sha256(raw).hexdigest(), pipeline)
        scan.assert_called_once_with(raw)
        scan.return_value = True
        assert feed.verify(raw, "kev", "a"*40, sha256(raw).hexdigest(), pipeline) == (1, 0)


def test_partial_args_never_use_fixture(monkeypatch):
    monkeypatch.setattr(sys, "argv", ["verify_public_feed", "--source", "kev"])
    with pytest.raises(SystemExit) as result:
        feed.main()
    assert result.value.code == 2


def test_mixed_results_still_fail(capsys):
    with patch.object(feed, "verify", side_effect=[(1, 0), Quarantined()]):
        assert feed.smoke(None) == 1
    output = capsys.readouterr().out
    assert "PASS synthetic nvd" in output and "REVIEW synthetic kev" in output
    assert "Apply the approved update" not in output


def test_changed_file(tmp_path, monkeypatch):
    path = tmp_path/"snapshot.json"
    path.write_bytes(b"{}")
    monkeypatch.setattr(sys, "argv", ["verify_public_feed", "--source", "kev", "--file",
                                     str(path), "--revision", "a"*40, "--sha256", "0"*64])
    with patch.object(feed, "cached_pipeline") as load:
        assert feed.main() == 1
        load.assert_not_called()
