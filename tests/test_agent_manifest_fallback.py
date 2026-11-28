import json
import logging
from types import SimpleNamespace

import pytest
from flask import Flask

import final_stability_patch as patch


@pytest.mark.parametrize("contents", [None, "{", '{"binaries": {}}'])
def test_missing_or_invalid_manifest_does_not_advertise_an_assumed_release(tmp_path, monkeypatch, contents):
    manifest = tmp_path / "latest.json"
    if contents is not None:
        manifest.write_text(contents, encoding="utf-8")
    monkeypatch.setattr(patch, "_local_agent_asset", lambda name: manifest if manifest.exists() else None)
    monkeypatch.setenv("LABRELAY_RELEASE_VERSION", "0.2.82")
    hub = SimpleNamespace(json=json, LOGGER=logging.getLogger(__name__), app=Flask(__name__))
    patch._install_update_repository_routes(hub)
    endpoint = hub.app.test_client().get("/agent/latest.json")

    result = patch._fallback_manifest(hub)

    assert result["versionName"] == ""
    assert result["binaries"] == {}
    assert result["error"] == "agent_manifest_unavailable"
    assert "installUrl" not in result
    assert endpoint.status_code == 503
    assert endpoint.get_json() == result


def test_verified_local_manifest_is_preserved(tmp_path, monkeypatch):
    expected = {"versionName": "0.2.83", "binaries": {"arm64": {"url": "http://localhost/agent/labrelay-linux-arm64"}}}
    manifest = tmp_path / "latest.json"
    manifest.write_text(json.dumps(expected), encoding="utf-8")
    monkeypatch.setattr(patch, "_local_agent_asset", lambda name: manifest)
    hub = SimpleNamespace(json=json, LOGGER=logging.getLogger(__name__), app=Flask(__name__))
    patch._install_update_repository_routes(hub)

    assert patch._fallback_manifest(hub) == expected
    endpoint = hub.app.test_client().get("/agent/latest.json")
    assert endpoint.status_code == 200
    assert endpoint.data == manifest.read_bytes()
