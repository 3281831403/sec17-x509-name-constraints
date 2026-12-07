"""Public acceptance tests for X.509 name constraint enforcement."""

from __future__ import annotations

import pytest

from namecon import (
    STAGES,
    compile_policy,
    extract_names,
    parse_chain,
    profile,
    run_constraints,
    screen_excluded,
    screen_permitted,
)


def policy(**over):
    raw = {
        "permitted": [
            {"type": "dns", "value": ".example.com"},
            {"type": "email", "value": "example.com"},
            {"type": "ip", "value": "10.0.0.0/8"},
            {"type": "uri", "value": ".example.com"},
        ],
        "excluded": [{"type": "dns", "value": ".corp.example.com"}],
        "max_names": 4,
    }
    raw.update(over)
    return {"ca": raw}


def leaf(**over):
    raw = {
        "subject": "CN=api.example.com",
        "san": [
            "dns:api.example.com",
            "email:ops@example.com",
            "ip:10.1.2.3",
            "uri:https://api.example.com/v1",
        ],
    }
    raw.update(over)
    return raw


def intermediate(**over):
    raw = {"subject": "CN=ExampleIntermediate", "san": ["dns:ca.example.com"]}
    raw.update(over)
    return raw


def chain():
    return [leaf(), intermediate()]


def test_all_name_kinds_are_screened_in_chain_order():
    state = run_constraints(policy(), chain())
    assert state["state"] == "allowed" and state["stages"] == list(STAGES)
    assert state["checked"] == 5
    assert state["names"][0] == "dns:api.example.com"
    assert state["names"][-1] == "dns:ca.example.com"
    assert profile()["kinds"] == ["dns", "email", "ip", "uri"]


def test_exclusion_beats_permission():
    state = run_constraints(policy(), [leaf(san=["dns:db.corp.example.com"]), intermediate()])
    assert state["state"] == "skipped" and state["reason"] == "excluded"
    assert state["name"] == "dns:db.corp.example.com"
    assert state["stages"] == list(STAGES[:4])


def test_ip_and_uri_constraints_match_networks_and_hosts():
    ok = run_constraints(
        policy(),
        [leaf(san=["ip:10.1.2.3", "uri:https://api.example.com:8443/v1?q=1"]), intermediate()],
    )
    assert ok["state"] == "allowed"
    bad = run_constraints(policy(), [leaf(san=["ip:11.0.0.1"]), intermediate()])
    assert bad["state"] == "skipped" and bad["reason"] == "permitted"


def test_email_constraint_applies_to_the_domain_part_only():
    ok = run_constraints(policy(), [leaf(san=["email:ops@example.com"]), intermediate()])
    assert ok["state"] == "allowed"
    bad = run_constraints(policy(), [leaf(san=["email:ops@notexample.com"]), intermediate()])
    assert bad["state"] == "skipped" and bad["reason"] == "permitted"


def test_every_certificate_in_the_chain_is_constrained():
    state = run_constraints(policy(), [leaf(), intermediate(san=["dns:evil.example.net"])])
    assert state["state"] == "skipped" and state["reason"] == "permitted"
    assert state["name"] == "dns:evil.example.net"
    with pytest.raises(ValueError):
        compile_policy(policy(max_names=5))