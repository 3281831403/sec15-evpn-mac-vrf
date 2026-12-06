"""Public smoke tests for the EVPN MAC-VRF admission pipeline."""

from __future__ import annotations

import pytest

from evpnmac import (
    STAGES,
    check_ingress,
    check_mobility,
    check_policy,
    check_routes,
    evpn_profile,
    ingress_digest,
    normalize_mac,
    route_target,
    run_evpn,
)


def route(**over):
    record = {
        "type": "mac-only",
        "mac": "02:00:00:00:00:01",
        "ip": "",
        "rt": "65000:100",
        "label": 100,
        "esi": "0000000000",
        "seq": 0,
        "age": 300,
        "path": [65001, 65002],
    }
    record.update(over)
    return record


def vrf(**over):
    raw = {
        "vni": 5000,
        "rd": "10.0.0.1:100",
        "import_rts": ["65000:100", "65000:200"],
        "routes": [route()],
        "flood": False,
    }
    raw.update(over)
    return raw


def test_profile_vocabulary_and_limits():
    front = evpn_profile()
    assert front["route_types"] == ["mac-ip", "mac-only", "imet"]
    assert front["min_vni"] == 1 and front["max_vni"] == 16777215
    assert front["max_routes"] == 8 and front["max_rts"] == 4
    assert front["max_label"] == 0xFFFFF and front["max_seq"] == 0x7FFFFFFF
    assert front["max_age"] == 86400 and front["max_path"] == 4
    assert front["stages"] == list(STAGES)


def test_ingress_envelope_vni_and_rd():
    state = check_ingress(vrf())
    assert state["vni"] == 5000 and state["rd"] == "10.0.0.1:100"
    assert state["stage"] == "ingress" and state["stages"] == ["ingress"]
    with pytest.raises(ValueError):
        check_ingress(vrf(vni=16777216))
    for bad in (0, -1, 0x1000000):
        with pytest.raises(ValueError):
            check_ingress(vrf(vni=bad))
    for bad in ("10.0.0.1", "0.0.0.0:5", "10.0.0.1:0", "010.0.0.1:5",
                "10.0.0.1:0100", "10.0.0.256:5"):
        with pytest.raises(ValueError):
            check_ingress(vrf(rd=bad))
    with pytest.raises(ValueError):
        check_ingress(dict(vrf(), extra=1))


def test_route_fields_and_bounds():
    state = check_routes(check_ingress(vrf()))
    assert len(state["records"]) == 1 and state["records"][0]["label"] == 100
    assert state["stage"] == "route" and state["stages"] == ["ingress", "route"]
    top = check_routes(check_ingress(vrf(routes=[route(label=0xFFFFF)])))
    assert top["records"][0]["label"] == 0xFFFFF
    for bad in (
        route(label=0),
        route(label=0x100000),
        route(mac="01:00:5e:00:00:01"),
        route(mac="00:00:00:00:00:00"),
        route(esi="000000000"),
        route(path=[65002, 65001]),
        route(path=[65001, 65001]),
    ):
        with pytest.raises(ValueError):
            check_routes(check_ingress(vrf(routes=[bad])))


def test_policy_import_filter_and_flood_flag():
    state = check_policy(check_routes(check_ingress(vrf())))
    assert state["stage"] == "policy" and state["stages"] == ["ingress", "route", "policy"]
    with pytest.raises(ValueError):
        check_policy(check_routes(check_ingress(vrf(routes=[route(rt="65000:999")]))))
    with pytest.raises(ValueError):
        check_ingress(vrf(flood="no"))
    with pytest.raises(ValueError):
        check_ingress(vrf(import_rts=None))


def test_verdict_echo_order_and_digest():
    raw = vrf(routes=[route(mac="02:00:00:00:00:03"),
                      route(mac="02:00:00:00:00:01", age=86400)])
    out = run_evpn(raw)
    assert out["state"] == "published" and out["stage"] == "verdict"
    assert out["stages"] == list(STAGES)
    assert out["vni"] == 5000 and out["rd"] == "10.0.0.1:100"
    assert [item["mac"] for item in out["database"]] == [
        "02:00:00:00:00:01", "02:00:00:00:00:03"
    ]
    assert out["digest"] == ingress_digest(raw) and run_evpn(raw) == out
    assert normalize_mac("02:00:00:00:00:01") == "02:00:00:00:00:01"
    assert route_target("65000:100") == (65000, 100)