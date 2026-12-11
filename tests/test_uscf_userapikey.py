"""Round-trip the workspace helper with a simulated Discourse browser approval."""

import io
import os
import stat
from types import SimpleNamespace
from urllib.parse import parse_qs, urlsplit

import pytest

from esum.core import keystore
from esum.engines.discourse import auth
from support.discourse import BASE, KEY, approve

pytest.importorskip("fcntl")
from esum.tools import uscf_userapikey as helper


@pytest.fixture
def pending_file(monkeypatch, tmp_path):
    path = tmp_path / "run" / "uscf-pending.json"
    monkeypatch.setattr(helper, "PENDING_FILE", path)
    synthetic_site = SimpleNamespace(engine="discourse", base_url=BASE)
    monkeypatch.setattr(helper.Registry, "discover", lambda **kwargs: {"uscf": synthetic_site})
    monkeypatch.delenv(helper.PAYLOAD_ENV, raising=False)
    return path


@pytest.mark.parametrize("via_env", [True, False])
def test_headless_login_round_trip(pending_file, monkeypatch, capsys, isolated, via_env):
    if via_env:
        keystore.save("uscf", {"key": "OLD_TEST_KEY", "client_id": "existing-client", "scopes": ["read"]})
    monkeypatch.setenv("ESUM_KEYSTORE", "keyring")
    assert helper.main(["start", "--site", "uscf", "--scopes", "read,notifications"]) == 0
    start = capsys.readouterr()
    url = start.out.strip()
    assert start.out == url + "\n" and not start.err
    assert url.startswith(f"{BASE}/user-api-key/new?")
    query = parse_qs(urlsplit(url).query)
    client_id = query["client_id"][0]
    assert query["scopes"] == ["read,notifications"]
    if via_env:
        assert client_id == "existing-client"
    else:
        assert client_id.startswith("esum-")
    assert stat.S_IMODE(pending_file.parent.stat().st_mode) == 0o700
    assert stat.S_IMODE(pending_file.stat().st_mode) == 0o600
    assert "PRIVATE KEY" not in start.out and KEY not in start.out and "OLD_TEST_KEY" not in start.out

    payload = approve(url)
    if via_env:
        monkeypatch.setenv(helper.PAYLOAD_ENV, payload)
    else:
        monkeypatch.setattr("sys.stdin", io.StringIO(payload + "\n"))
    assert helper.main(["finish", "--site", "uscf"]) == 0
    assert capsys.readouterr() == ("saved: read,notifications\n", "")
    assert not pending_file.exists()
    assert (isolated / "auth" / "uscf.json").is_file()
    saved = auth.load_key("uscf")
    assert saved["key"] == KEY and saved["client_id"] == client_id and saved["scopes"] == ["read", "notifications"]
    assert os.environ["ESUM_KEYSTORE"] == "file"


def test_failed_finish_keeps_pending_login_without_echoing_input(pending_file, monkeypatch, capsys):
    assert helper.main(["start", "--site", "uscf"]) == 0
    url = capsys.readouterr().out.strip()
    wrong_approval = approve(url, nonce="wrong-nonce")
    monkeypatch.setenv(helper.PAYLOAD_ENV, wrong_approval)
    assert helper.main(["finish", "--site", "uscf"]) == 1
    out, err = capsys.readouterr()
    assert not out
    assert err == "error: could not finish login. Check the pending file and the browser approval.\n"
    assert pending_file.exists() and auth.load_key("uscf") is None

    monkeypatch.setenv(helper.PAYLOAD_ENV, approve(url))
    assert helper.main(["finish", "--site", "uscf"]) == 0
    assert capsys.readouterr() == ("saved: read\n", "")
    assert not pending_file.exists()
