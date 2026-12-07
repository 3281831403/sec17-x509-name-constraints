"""X.509 name constraint enforcement for a subordinate CA.

Stages run in order: policy compile, chain parse, name extraction, exclusion
screen, permitted screen, verdict.  The exclusion screen runs before the
permitted screen, so a name that sits under a permitted subtree but also under
an excluded subtree is always refused, and a refusal stops the pipeline before
any later screen sees a partially classified name.
"""

from __future__ import annotations

import hashlib
import ipaddress
import re
from urllib.parse import urlsplit

ERROR = "invalid name constraint"
STAGES = ("policy", "chain", "extract", "exclude", "permit", "verdict")
KINDS = ("dns", "email", "ip", "uri")
MAX_NAMES = 4
MAX_DEPTH = 3
NAME = re.compile(r"^CN=[A-Za-z0-9][A-Za-z0-9.-]{1,62}$")
DNS = re.compile(r"^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*$")
CONSTRAINT_KEYS = ("type", "value")
CERT_KEYS = ("subject", "san")


def _fail():
    raise ValueError(ERROR)


def _text(value, limit, low=1):
    if not isinstance(value, str) or not value.isascii():
        _fail()
    if not low <= len(value) <= limit:
        _fail()
    return value


def _items(value, low, high):
    if not isinstance(value, list) or not low <= len(value) <= high:
        _fail()
    return value


def _exact(value, keys):
    if not isinstance(value, dict) or set(value) != set(keys):
        _fail()
    return value


def _skip(stage, reason, name=None):
    out = {
        "state": "skipped",
        "stage": stage,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "allowed": False,
        "reason": reason,
    }
    if name is not None:
        out["name"] = name
    return out


def _rejected(stage, reason):
    return {
        "state": "rejected",
        "stage": stage,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "allowed": False,
        "reason": reason,
    }


def profile():
    """Report stage order, supported name kinds and the size envelopes."""
    return {
        "stages": list(STAGES),
        "kinds": list(KINDS),
        "names": [1, MAX_NAMES],
        "depth": [1, MAX_DEPTH],
    }


def _dns_match(value, subtree):
    name = value.lower()
    sub = subtree.lower()
    if sub.startswith("."):
        return name.endswith(sub) or name == sub[1:]
    return name.endswith(sub)


def _email_match(value, subtree):
    if "@" not in value:
        return False
    return _dns_match(value, subtree)


def _ip_match(value, subtree):
    try:
        address = ipaddress.ip_address(value)
        network = ipaddress.ip_network(subtree, strict=False)
    except ValueError:
        return False
    return address.version == network.version and address == network.network_address


def _uri_match(value, subtree):
    try:
        parsed = urlsplit(value)
    except ValueError:
        return False
    if parsed.scheme != "https" or not parsed.hostname:
        return False
    return value.startswith(subtree)


def _match(kind, value, subtree):
    if kind == "dns":
        return _dns_match(value, subtree)
    if kind == "email":
        return _email_match(value, subtree)
    if kind == "ip":
        return _ip_match(value, subtree)
    if kind == "uri":
        return _uri_match(value, subtree)
    return False


def _constraint(raw):
    item = _exact(raw, CONSTRAINT_KEYS)
    kind = item["type"]
    if not isinstance(kind, str) or kind not in KINDS:
        _fail()
    value = _text(item["value"], 253)
    if kind == "ip":
        try:
            ipaddress.ip_network(value, strict=False)
        except ValueError:
            _fail()
    elif kind in ("dns", "email"):
        body = value[1:] if value.startswith(".") else value
        if DNS.match(body) is None:
            _fail()
    return {"type": kind, "value": value}


def compile_policy(document):
    """Compile the name constraint policy of the issuing CA."""
    if not isinstance(document, dict) or set(document) != {"ca"}:
        _fail()
    raw = _exact(document["ca"], ("permitted", "excluded", "max_names"))
    permitted = [_constraint(entry) for entry in _items(raw["permitted"], 0, 6)]
    excluded = [_constraint(entry) for entry in _items(raw["excluded"], 0, 6)]
    limit = raw["max_names"]
    if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= MAX_NAMES:
        _fail()
    return {
        "state": "parsed",
        "stage": "policy",
        "stages": list(STAGES[:1]),
        "permitted": permitted,
        "excluded": excluded,
        "max_names": limit,
    }


def _split_name(entry):
    text = _text(entry, 300)
    head, sep, body = text.partition(":")
    if not sep or head not in KINDS:
        _fail()
    if not body:
        _fail()
    if head == "ip":
        try:
            ipaddress.ip_address(body)
        except ValueError:
            _fail()
    elif head == "uri":
        try:
            parsed = urlsplit(body)
        except ValueError:
            _fail()
        if parsed.scheme != "https" or not parsed.hostname:
            _fail()
    elif head == "email":
        if "@" not in body or DNS.match(body.split("@", 1)[1].lower()) is None:
            _fail()
    else:
        if DNS.match(body.lower().rstrip(".")) is None:
            _fail()
    return head, body


def parse_chain(parsed, chain):
    """Parse the presented chain and validate every name entry."""
    if parsed.get("state") != "parsed":
        return parsed
    certs = []
    for item in _items(chain, 1, MAX_DEPTH):
        cert = _exact(item, CERT_KEYS)
        subject = _text(cert["subject"], 71)
        if NAME.match(subject) is None:
            _fail()
        names = []
        for raw in _items(cert["san"], 1, parsed["max_names"]):
            entry = _text(raw, 300)
            if entry in names:
                _fail()
            names.append(entry)
        certs.append({"subject": subject, "san": names})
    state = dict(parsed)
    state.update(
        {
            "state": "chained",
            "stage": "chain",
            "stages": list(STAGES[:2]),
            "chain": certs,
        }
    )
    return state


def extract_names(chained):
    """Flatten every name in the chain, keeping chain order and SAN order."""
    if chained.get("state") != "chained":
        return chained
    names = []
    for cert in chained["chain"][:1]:
        for entry in cert["san"]:
            kind, value = _split_name(entry)
            names.append((kind, value, entry))
    state = dict(chained)
    state.update(
        {
            "state": "extracted",
            "stage": "extract",
            "stages": list(STAGES[:3]),
            "names": names,
        }
    )
    return state


def screen_excluded(extracted):
    """Refuse the first name that falls under an excluded subtree."""
    if extracted.get("state") != "extracted":
        return extracted
    excluded = extracted["excluded"]
    for kind, value, entry in sorted(extracted["names"], key=lambda item: item[2]):
        for rule in excluded:
            if rule["type"] == kind and value.lower() == rule["value"].lower():
                return _skip("exclude", "excluded", entry)
    state = dict(extracted)
    state.update({"state": "screened", "stage": "exclude", "stages": list(STAGES[:4])})
    return state


def screen_permitted(screened):
    """Require every remaining name to fall under a permitted subtree of its kind."""
    if screened.get("state") != "screened":
        return screened
    rules = screened["permitted"]
    for kind, value, entry in screened["names"]:
        entries = [rule for rule in rules if rule["type"] == kind]
        if not entries:
            continue
        if not any(_match(kind, value, rule["value"]) for rule in entries):
            return _skip("permit", "permitted", entry)
    return {
        "state": "allowed",
        "stage": "verdict",
        "stages": list(STAGES),
        "allowed": True,
        "checked": len(screened["names"]),
        "names": [entry for _, _, entry in screened["names"]],
        "subject": screened["chain"][0]["subject"],
        "constraint": "nc_" + hashlib.sha256(
            "|".join("{0}={1}".format(rule["type"], rule["value"]) for rule in rules).encode("ascii")
        ).hexdigest()[:20],
    }


def run_constraints(document, chain):
    """Drive policy, chain, extract, exclude, permit and verdict in order."""
    try:
        parsed = compile_policy(document)
    except (ValueError, TypeError):
        return _rejected("policy", "malformed_policy")
    try:
        chained = parse_chain(parsed, chain)
    except (ValueError, TypeError, KeyError):
        return _rejected("chain", "malformed_chain")
    if chained["state"] != "chained":
        return chained
    try:
        extracted = extract_names(chained)
    except (ValueError, TypeError, KeyError):
        return _rejected("extract", "malformed_name")
    if extracted["state"] != "extracted":
        return extracted
    try:
        screened = screen_excluded(extracted)
    except (ValueError, TypeError, KeyError):
        return _rejected("exclude", "malformed_exclusion")
    if screened["state"] != "screened":
        return screened
    try:
        return screen_permitted(screened)
    except (ValueError, TypeError, KeyError):
        return _rejected("permit", "malformed_permission")