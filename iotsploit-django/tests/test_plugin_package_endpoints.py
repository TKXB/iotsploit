"""Package mutation requires administrator access and a published example."""

import os

import django
import pytest
from django.apps import apps

if not apps.ready:
    os.environ.setdefault("DJANGO_SETTINGS_MODULE", "iotsploit_django.settings.dev")
    django.setup()

from django.test import Client  # noqa: E402

from iotsploit_django.view_handlers import plugin_package_views as packages  # noqa: E402

pytestmark = pytest.mark.contract

_ROOT = "/api/plugin_packages/"
_SAMPLE = _ROOT + "sample-summary/"
_AUTH = {"HTTP_AUTHORIZATION": "Bearer test-admin"}


@pytest.fixture
def client(monkeypatch, tmp_path):
    monkeypatch.setenv("IOTSPLOIT_PLUGIN_PACKAGES_TOKEN", "test-admin")
    monkeypatch.setenv("IOTSPLOIT_PLUGIN_PACKAGES_DIR", str(tmp_path))
    monkeypatch.setattr(packages, "_lease", packages.FileResourceLease(tmp_path / "locks"))
    return Client(enforce_csrf_checks=True)


@pytest.mark.parametrize("method, route", [("get", _ROOT), ("post", _SAMPLE + "install/")])
def test_requires_https_and_bearer(client, method, route):
    request = getattr(client, method)
    assert request(route, secure=True).status_code == 403
    assert request(route, **_AUTH).status_code == 403


def test_list_and_unknown_package(client):
    response = client.get(_ROOT, secure=True, **_AUTH)
    assert response.status_code == 200
    assert {entry["id"] for entry in response.json()["packages"]} == {
        "sample-summary", "interactive-wheel-demo",
    }
    for entry in response.json()["packages"]:
        assert entry["sha256"] == packages._EXAMPLES[entry["id"]].digest
    response = client.post(_ROOT + "unlisted/install/", secure=True, **_AUTH)
    assert response.status_code == 404


def test_tampered_wheel_cannot_install(client, monkeypatch, tmp_path):
    monkeypatch.setattr(packages, "_state", lambda example: "available")
    example = packages._EXAMPLES["sample-summary"]
    (tmp_path / example.filename).write_bytes(b"unexpected content")

    def never_install(path):
        pytest.fail("an unverified wheel reached the installer")

    monkeypatch.setattr(packages.plugin_wheel, "install_local_wheel", never_install)
    response = client.post(_SAMPLE + "install/", secure=True, **_AUTH)
    assert response.status_code == 409
    assert "published example" in response.json()["message"]


def test_uninstall_refuses_different_build(client, monkeypatch):
    monkeypatch.setattr(packages, "_state", lambda example: "conflict")

    def never_uninstall(distribution):
        pytest.fail("a different installed build reached the uninstaller")

    monkeypatch.setattr(packages.plugin_wheel, "uninstall_local_wheel", never_uninstall)
    assert client.post(_SAMPLE + "uninstall/", secure=True, **_AUTH).status_code == 409


def test_loopback_http_requires_the_configured_host_peer_and_token(client, monkeypatch):
    monkeypatch.setenv("IOTSPLOIT_PLUGIN_PACKAGES_HTTP_HOST", "127.0.0.1:8888")
    monkeypatch.setenv("IOTSPLOIT_PLUGIN_PACKAGES_HTTP_TOKEN", "local-token")
    local = {"HTTP_HOST": "127.0.0.1:8888", "HTTP_AUTHORIZATION": "Bearer local-token"}
    assert client.get(_ROOT, **local).status_code == 200
    assert client.get(_ROOT, **(local | {"REMOTE_ADDR": "192.0.2.2"})).status_code == 403
    assert client.get(_ROOT, **(local | {"HTTP_HOST": "testserver"})).status_code == 403
    assert client.get(_ROOT, **(local | _AUTH)).status_code == 403
