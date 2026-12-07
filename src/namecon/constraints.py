"""X.509 name constraint enforcement for a subordinate CA.

Stages run in order: policy compile, chain parse, name extraction, exclusion
screen, permitted screen, verdict.  The exclusion screen runs before the
permitted screen, so a name that sits under a permitted subtree but also under
an excluded subtree is always refused, and a refusal stops the pipeline before
any later screen sees a partially classified name.

Contract enforced here:

* Exclusion is evaluated first.  Names are visited in certificate order and
  then SAN order; the first entry that violates a constraint is the reported
  conclusion and the pipeline stops.
* An empty ``permitted`` list denies every name; an empty ``excluded`` list
  performs no exclusion.  A name kind for which the policy has no permitted
  rule of that same type is denied.
* A DNS/host subtree with a leading dot (``.example.com``) matches proper
  subdomains only, never the apex itself.  A subtree without a leading dot
  (``example.com``) matches the apex and every subdomain.  Comparison is
  ASCII case-insensitive and a single trailing dot (absolute-name form) is
  normalized away on both sides; the original entry text is preserved in
  every report and in the returned name list.
* Email constraints apply only to the domain part after ``@``.
* IP constraints decide address membership in a CIDR network; the network
  number string is never compared verbatim.
* URI constraints compare only the hostname; port, path, query and fragment
  are ignored for matching, and a URI name whose scheme is not ``https`` is
  malformed.
* Constraint types are independent: a rule of one type never screens a name
  of another type.  Every certificate on the presented chain (not just the
  leaf) has all of its SAN entries screened.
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


# ---------------------------------------------------------------------------
# Host / subtree matching shared by dns, email-domain and uri-host names
# ---------------------------------------------------------------------------

def _normalize_host(host):
    """Fold ASCII case and normalize one trailing root dot.

    Inputs are ASCII strings (enforced by ``_text``).  A single trailing dot
    denotes the absolute/root form of a name and compares equal to the
    undotted form.  Multiple trailing dots are left intact here and rejected
    by the grammar validation.
    """
    normalized = host.lower()
    if normalized.endswith("."):
        normalized = normalized[:-1]
    return normalized


def _valid_host_syntax(host):
    """Return True for a syntactically valid DNS host (one trailing dot ok)."""
    candidate = _normalize_host(host)
    if not candidate or len(candidate) > 253:
        return False
    return DNS.match(candidate) is not None


def _host_in_subtree(host, subtree):
    """Label-boundary-aware subtree test with the task's dot semantics.

    A leading dot on ``subtree`` (``.example.com``) restricts the match to
    proper subdomains of the subtree domain.  Without the leading dot
    (``example.com``) the apex itself and all of its subdomains match.
    Matching is ASCII case-insensitive and trailing-root-dot normalized.
    """
    name = _normalize_host(host)
    dotted_prefix = subtree.startswith(".")
    domain = _normalize_host(subtree[1:] if dotted_prefix else subtree)
    if not name or not domain:
        return False
    if dotted_prefix:
        # The dot boundary before the subtree domain is mandatory, so the
        # apex (name == domain) can never match a dotted-prefix constraint.
        return name.endswith("." + domain)
    return name == domain or name.endswith("." + domain)


def _dns_match(value, subtree):
    return _host_in_subtree(value, subtree)


def _email_match(value, subtree):
    # An email constraint scopes only the domain part after '@'; the local
    # part never participates in the subtree comparison.
    if "@" not in value:
        return False
    domain = value.split("@", 1)[1]
    return _host_in_subtree(domain, subtree)


def _ip_match(value, subtree):
    try:
        address = ipaddress.ip_address(value)
        network = ipaddress.ip_network(subtree, strict=False)
    except (ValueError, TypeError):
        return False
    try:
        # CIDR membership: the address belongs to the network range, rather
        # than the address string being equal to the network number.
        return address in network
    except TypeError:
        # Address and network from different IP families never belong together.
        return False


def _uri_match(value, subtree):
    try:
        parsed = urlsplit(value)
    except ValueError:
        return False
    if parsed.scheme != "https":
        return False
    host = parsed.hostname
    if not host:
        return False
    # Only the hostname is constrained; port, path, query and fragment are
    # deliberately ignored.
    return _host_in_subtree(host, subtree)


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
    else:
        # dns / email / uri constraints are host subtrees in DNS syntax,
        # optionally carrying a leading dot and/or one trailing root dot.
        host_part = value[1:] if value.startswith(".") else value
        if not _valid_host_syntax(host_part):
            _fail()
    # The original value text is retained; matching normalizes as needed.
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
        # Non-https URI names (or URIs without a host) are malformed.
        if parsed.scheme != "https" or not parsed.hostname:
            _fail()
    elif head == "email":
        if "@" not in body:
            _fail()
        domain = body.split("@", 1)[1]
        if not _valid_host_syntax(domain):
            _fail()
    else:  # dns
        if not _valid_host_syntax(body):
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
    # Every certificate on the chain contributes its SAN entries; screening
    # only the leaf would let a constrained intermediate/CA issue out of fence.
    for cert in chained["chain"]:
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
    """Refuse the first name that falls under an excluded subtree.

    The scan follows certificate/SAN order and applies only rules of the
    same name type.  Exclusion is a complete pass that runs before the
    permitted screen, so an excluded name is always reported as excluded
    even when it also sits inside a permitted subtree.
    """
    if extracted.get("state") != "extracted":
        return extracted
    excluded = extracted["excluded"]
    for kind, value, entry in extracted["names"]:
        for rule in excluded:
            if rule["type"] == kind and _match(kind, value, rule["value"]):
                return _skip("exclude", "excluded", entry)
    state = dict(extracted)
    state.update({"state": "screened", "stage": "exclude", "stages": list(STAGES[:4])})
    return state


def screen_permitted(screened):
    """Require every remaining name to fall under a permitted subtree.

    Names are visited in chain/SAN order and the first name without a
    matching permitted rule of its own type is refused.  A kind with no
    permitted entries at all (including an empty permitted list) is denied.
    """
    if screened.get("state") != "screened":
        return screened
    rules = screened["permitted"]
    for kind, value, entry in screened["names"]:
        entries = [rule for rule in rules if rule["type"] == kind]
        if not entries or not any(_match(kind, value, rule["value"]) for rule in entries):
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
