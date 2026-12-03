"""POST /api/create_target/ and /api/edit_target/ against the whole model.

The write contract used to stop at components: buses and edges were dropped
without a word, so a client could post a complete network, be told it was
created, and get back a bag of components with no topology. These tests send
what a client actually builds and check what survives -- and check that a
payload the model refuses comes back saying why, rather than as a bare 500.

The last test is not about a view. Everything above it stops at the request
boundary, with a fake standing in for the database, so the store was free to
accept a target the views would have refused -- and a row with no id, which no
route taking a target_id can reach, is on a rig because of it.
"""

from __future__ import annotations

import json
import os
from datetime import datetime

import django
import pytest
from django.apps import apps

if not apps.ready:
    os.environ.setdefault("DJANGO_SETTINGS_MODULE", "iotsploit_django.settings.dev")
    django.setup()

from django.test import RequestFactory  # noqa: E402
from sqlalchemy import create_engine  # noqa: E402
from sqlalchemy.orm import sessionmaker  # noqa: E402

import iotsploit_django.view_handlers.target_views as views  # noqa: E402
from iotsploit_core.domain.observation import ObservationRecord  # noqa: E402
from iotsploit_core.domain.observation_reconcile import reconcile_observations  # noqa: E402
from iotsploit_core.domain.target import Vehicle  # noqa: E402
from iotsploit_django.adapters.django.target_models import TargetDBModel, TargetManager  # noqa: E402

pytestmark = pytest.mark.contract

TARGET_ID = "write_contract_target"


def network(**overrides):
    """A target that is a network, not a bag of components."""
    payload = {
        "target_id": TARGET_ID,
        "name": "Bench Router",
        "type": "router",
        "status": "active",
        "properties": {"note": "x"},
        "components": [
            {
                "component_id": "c_soc",
                "name": "SoC",
                "type": "generic",
                "status": "active",
                "facets": {"ssh": {"port": 22, "user": "root"}},
                "properties": {},
            }
        ],
        "buses": [
            {"bus_id": "b_lan", "name": "LAN", "type": "ethernet", "properties": {}}
        ],
        "edges": [
            {
                "source": "c_soc",
                "target": "b_lan",
                "relation": "bus_member",
                "properties": {"role": "uplink"},
            }
        ],
    }
    payload.update(overrides)
    return payload


class FakeManager:
    """Stands in for the singleton, which is bound to the real database."""

    def __init__(self, existing=None):
        self.existing = list(existing or [])
        self.saved = None

    def get_all_targets(self):
        return self.existing

    # The views hydrate through the real code path, so validation is real.
    create_target_instance = TargetManager.create_target_instance
    _hydrate_target = staticmethod(TargetManager._hydrate_target)

    def save_target(self, instance):
        self.saved = json.loads(instance.model_dump_json())

    def update_target(self, data):
        self.saved = data
        return True


@pytest.fixture
def manager(monkeypatch):
    def install(existing=None):
        fake = FakeManager(existing)
        monkeypatch.setattr(views.TargetManager, "get_instance", staticmethod(lambda: fake))
        return fake

    return install


def create(payload):
    request = RequestFactory().post(
        "/api/create_target/",
        data=json.dumps(payload),
        content_type="application/json",
    )
    return views.create_target(request)


def edit(updates, target_id=TARGET_ID):
    request = RequestFactory().post(
        "/api/edit_target/",
        data=json.dumps({"target_id": target_id, "updates": updates}),
        content_type="application/json",
    )
    return views.edit_target(request)


# ── create ──────────────────────────────────────────────────────────


def test_create_stores_the_topology_it_was_given(manager):
    fake = manager()

    response = create(network())

    assert json.loads(response.content)["status"] == "success"
    assert [b["bus_id"] for b in fake.saved["buses"]] == ["b_lan"]
    assert [e["relation"] for e in fake.saved["edges"]] == ["bus_member"]


def test_create_keeps_what_an_edge_records_about_itself(manager):
    fake = manager()

    create(network())

    assert fake.saved["edges"][0]["properties"] == {"role": "uplink"}


def test_create_without_topology_still_works(manager):
    """Every client that predates this sends no buses and no edges."""
    fake = manager()
    payload = network()
    del payload["buses"]
    del payload["edges"]

    assert json.loads(create(payload).content)["status"] == "success"
    assert fake.saved["buses"] == []
    assert fake.saved["edges"] == []


def test_an_edge_pointing_at_nothing_is_a_400_that_says_so(manager):
    """The model refuses it. The caller has to be told why, or it cannot
    correct itself -- this used to surface as a bare 500."""
    manager()

    response = create(network(edges=[
        {"source": "c_ghost", "target": "b_lan", "relation": "bus_member", "properties": {}}
    ]))

    assert response.status_code == 400
    body = json.loads(response.content)["error"]
    assert "c_ghost" in body


def test_a_duplicate_id_is_still_refused(manager):
    manager(existing=[{"target_id": TARGET_ID}])

    assert create(network()).status_code == 400


def test_missing_required_fields_are_still_refused(manager):
    manager()
    payload = network()
    del payload["name"]

    assert create(payload).status_code == 400


# ── edit ────────────────────────────────────────────────────────────


@pytest.fixture
def stored(manager):
    return manager(existing=[network()])


def test_edit_replaces_the_topology(stored):
    response = edit({
        "buses": [
            {"bus_id": "b_lan", "name": "LAN", "type": "ethernet", "properties": {}},
            {"bus_id": "b_wan", "name": "WAN", "type": "ethernet", "properties": {}},
        ],
        "edges": [
            {"source": "c_soc", "target": "b_wan", "relation": "connects", "properties": {}},
        ],
    })

    assert json.loads(response.content)["status"] == "success"
    assert [b["bus_id"] for b in stored.saved["buses"]] == ["b_lan", "b_wan"]
    assert stored.saved["edges"][0]["relation"] == "connects"


def test_edit_rejects_an_edge_the_update_orphaned(stored):
    """Deleting the component an edge names is the commonest way to get here."""
    response = edit({"components": []})

    assert response.status_code == 400
    assert "c_soc" in json.loads(response.content)["error"]


def test_edit_leaves_topology_alone_when_it_is_not_mentioned(stored):
    edit({"name": "Renamed"})

    assert stored.saved["name"] == "Renamed"
    assert [b["bus_id"] for b in stored.saved["buses"]] == ["b_lan"]
    assert len(stored.saved["edges"]) == 1


def test_the_whitelist_is_still_a_whitelist(stored):
    edit({"target_id": "renamed", "created_at": "1999-01-01"})

    assert stored.saved["target_id"] == TARGET_ID
    assert "created_at" not in stored.saved


# ── the store ───────────────────────────────────────────────────────


def test_the_store_refuses_a_target_with_no_id():
    """An id-less row is unreachable once written, so it is refused going in.

    The guard has to run before the session opens: `add_target` and
    `update_target` both funnel through here, and neither checks anything
    itself.
    """

    class NoDatabase:
        def Session(self):
            raise AssertionError("save_target reached the database with an unusable id")

    stranded = TargetManager._hydrate_target({}, Vehicle)

    with pytest.raises(ValueError, match="target_id is required"):
        TargetManager.save_target(NoDatabase(), stranded)

@pytest.mark.parametrize("bad_id, reason", [(None, "is required"), ("   ", "is required"), (" c_soc ", "duplicate component_id")])
def test_component_id_validation_reports_the_row_on_both_write_routes(stored, bad_id, reason):
    payload = network(target_id="new_target")
    payload["components"].append({"component_id": bad_id, "name": "Gateway", "type": "generic"})

    for response in (
        create(payload),
        edit({"components": payload["components"], "edges": [{"source": "unknown", "target": "b_lan", "relation": "bus_member"}]}),
    ):
        assert response.status_code == 400
        assert "component #2 ('Gateway')" in json.loads(response.content)["error"]
        assert reason in json.loads(response.content)["error"]
    assert stored.saved is None


def test_create_rejects_duplicate_legacy_interface_ids(manager):
    fake = manager()
    payload = network(interfaces=[{"interface_id": "c_soc", "name": "Ethernet"}])

    response = create(payload)

    assert response.status_code == 400
    assert "duplicate component_id" in json.loads(response.content)["error"]
    assert fake.saved is None


def test_edit_requires_explicit_edges_when_repairing_a_shared_endpoint(manager):
    data = network()
    data["components"].append({"component_id": "c_soc", "name": "Gateway", "type": "generic"})
    stored = manager(existing=[data])
    repaired = [data["components"][0], {**data["components"][1], "component_id": "gateway-fixed"}]

    response = edit({"components": repaired})

    assert response.status_code == 400
    assert "Edge #1: ambiguous source" in json.loads(response.content)["error"]
    assert stored.saved is None
    assert edit({"components": repaired, "edges": data["edges"]}).status_code == 200


def test_repaired_host_observation_resolves_after_saving_and_reloading(monkeypatch):
    engine = create_engine("sqlite://")
    try:
        TargetDBModel.__table__.create(engine)
        manager = object.__new__(TargetManager)
        manager.Session = sessionmaker(bind=engine)
        manager.current_target = None
        monkeypatch.setattr(views.TargetManager, "get_instance", lambda: manager)
        host = "192.168.1.31"
        component = {
            "component_id": "",
            "name": "Gateway",
            "facets": {"doip": {"host": host, "logical_address": 4096}},
        }
        edge = {"source": "", "target": "b_lan", "relation": "bus_member"}
        legacy = network(components=[component], edges=[edge])
        with manager.Session.begin() as session:
            session.add(TargetDBModel(manager.create_target_instance(legacy)))

        observation = ObservationRecord(
            fact_id="existing-host", scan_id="saved-scan", target_id=TARGET_ID,
            component_id=None,
            scope_key="nmap:lan:192.168.1.0/24", source="nmap",
            protocol="ip", subject_kind="host", subject_id=host,
            observed_property="alive", value=True, observed_at=datetime(2026, 12, 3),
        )
        before, _ = reconcile_observations(manager.get_target(TARGET_ID), [observation], [])
        assert before[0].resolved_component_id is None

        response = edit({
            "components": [{**component, "component_id": "gateway-fixed"}],
            "edges": [{**edge, "source": "gateway-fixed"}],
        })

        assert response.status_code == 200
        reloaded = manager.get_target(TARGET_ID)
        assert reloaded["edges"][0]["source"] == "gateway-fixed"
        assert reloaded["components"][0]["facets"]["doip"]["host"] == host
        after, _ = reconcile_observations(reloaded, [observation], [])
        assert after[0].resolved_component_id == "gateway-fixed"
    finally:
        engine.dispose()
