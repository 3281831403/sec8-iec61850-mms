"""IEC 61850 MMS association negotiation and access control.

A session moves through four stages: APDU parsing, association negotiation,
service dispatch with variable authorization, and event rendering.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

KINDS = ("initiate", "confirmed", "response", "release", "abort")
ORDER = ("read", "write", "control", "report", "file")
DECIMAL = re.compile(r"(?:0|[1-9][0-9]*)\Z")
VARIABLE = re.compile(r"[A-Za-z][A-Za-z0-9]*/[A-Za-z][A-Za-z0-9.]*\Z")
PATTERN = re.compile(r"[A-Za-z][A-Za-z0-9]*/(\*|[A-Za-z][A-Za-z0-9.]*)\Z")


class MmsError(ValueError):
    """Raised when an APDU or a session operation is invalid."""


class PolicyError(ValueError):
    """Raised when the association policy document is malformed."""


@dataclass(frozen=True)
class Apdu:
    kind: str
    invoke: int
    version: object = None
    max_pdu: object = None
    services: tuple = ()
    service: object = None
    variable: object = None
    result: object = None


@dataclass(frozen=True)
class Event:
    kind: str
    invoke: int
    action: str
    reason: str = ""
    outstanding: int = 0


@dataclass
class Association:
    phase: str = "new"
    version: int = 0
    max_pdu: int = 0
    services: tuple = ()
    outstanding: set = field(default_factory=set)
    accepted: int = 0
    rejected: int = 0


@dataclass(frozen=True)
class Policy:
    version: int
    max_pdu: int
    max_outstanding: int
    services: tuple
    allow: tuple


@dataclass(frozen=True)
class Report:
    events: tuple
    accepted: int
    rejected: int
    phase: str
    outstanding: int


def parse_apdu(text):
    """Parse one five field MMS APDU."""
    if not isinstance(text, str):
        raise MmsError("apdu must be text")
    parts = text.split()
    if len(parts) != 5:
        raise MmsError("an apdu carries five fields")
    kind, invoke_text, a, b, c = parts
    if kind not in KINDS:
        raise MmsError("unknown apdu kind: %s" % kind)
    if not DECIMAL.match(invoke_text):
        raise MmsError("invoke identifier must be a canonical decimal")
    invoke = int(invoke_text)
    if not 1 <= invoke <= 0xFFFF:
        raise MmsError("invoke identifier is out of range")
    if kind == "initiate":
        if not DECIMAL.match(a) or not DECIMAL.match(b):
            raise MmsError("version and pdu size must be canonical decimals")
        version = int(a)
        max_pdu = int(b)
        if not 1 <= version <= 3:
            raise MmsError("protocol version is out of range")
        if not 64 <= max_pdu <= 65000:
            raise MmsError("pdu size is out of range")
        if c == "-":
            raise MmsError("an initiate apdu needs a service list")
        services = tuple(c.split("|"))
        for service in services:
            if service not in ORDER:
                raise MmsError("unknown service: %s" % service)
        if len(set(services)) != len(services):
            raise MmsError("services must be unique")
        if tuple(services) != tuple(sorted(services, key=ORDER.index)):
            raise MmsError("services must follow the canonical order")
        return Apdu(
            kind=kind, invoke=invoke, version=version, max_pdu=max_pdu,
            services=services,
        )
    if kind == "confirmed":
        if a not in ORDER:
            raise MmsError("unknown confirmed service: %s" % a)
        if not VARIABLE.match(b):
            raise MmsError("variable reference is malformed")
        if c != "-":
            raise MmsError("confirmed apdus end with a dash")
        return Apdu(kind=kind, invoke=invoke, service=a, variable=b)
    if kind == "response":
        if a not in ("ok", "err"):
            raise MmsError("response result is ok or err")
        if b != "-" or c != "-":
            raise MmsError("response apdus end with two dashes")
        return Apdu(kind=kind, invoke=invoke, result=a)
    if b != "-" or c != "-":
        raise MmsError("release and abort apdus end with two dashes")
    return Apdu(kind=kind, invoke=invoke)


def parse_policy(text):
    """Parse the association policy document."""
    if not isinstance(text, str):
        raise PolicyError("policy must be text")
    version = None
    max_pdu = None
    max_outstanding = None
    services = None
    allow = []
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split()
        keyword, values = parts[0], parts[1:]
        if keyword == "allow":
            if not values:
                raise PolicyError("allow needs at least one reference")
            for value in values:
                if not PATTERN.match(value):
                    raise PolicyError("allowed reference is malformed")
                allow.append(value)
            continue
        if keyword not in ("version", "max_pdu", "max_outstanding", "services"):
            raise PolicyError("unknown policy keyword: %s" % keyword)
        if keyword == "services":
            if services is not None:
                raise PolicyError("duplicate services line")
            if not values:
                raise PolicyError("services needs at least one name")
            for value in values:
                if value not in ORDER:
                    raise PolicyError("unknown service in policy: %s" % value)
            if len(set(values)) != len(values):
                raise PolicyError("services must be unique")
            if tuple(values) != tuple(sorted(values, key=ORDER.index)):
                raise PolicyError("services must follow the canonical order")
            services = tuple(values)
            continue
        if len(values) != 1:
            raise PolicyError("%s takes one value" % keyword)
        if not DECIMAL.match(values[0]):
            raise PolicyError("%s must be a canonical decimal" % keyword)
        number = int(values[0])
        if keyword == "version":
            if version is not None:
                raise PolicyError("duplicate version line")
            if not 1 <= number <= 3:
                raise PolicyError("version is out of range")
            version = number
        elif keyword == "max_pdu":
            if max_pdu is not None:
                raise PolicyError("duplicate max_pdu line")
            if not 64 <= number <= 65000:
                raise PolicyError("max_pdu is out of range")
            max_pdu = number
        else:
            if max_outstanding is not None:
                raise PolicyError("duplicate max_outstanding line")
            if not 1 <= number <= 16:
                raise PolicyError("max_outstanding is out of range")
            max_outstanding = number
    if version is None or max_pdu is None or services is None:
        raise PolicyError("policy needs version, max_pdu and services")
    return Policy(
        version=version,
        max_pdu=max_pdu,
        max_outstanding=2 if max_outstanding is None else max_outstanding,
        services=services,
        allow=tuple(allow),
    )


def new_association():
    """Return a fresh association state."""
    return Association()


def _allowed(variable, patterns):
    for pattern in patterns:
        if pattern.endswith("/*"):
            if variable.split("/", 1)[0] == pattern[:-2]:
                return True
        elif variable == pattern:
            return True
    return False


def _reject(state, apdu, reason):
    state.rejected += 1
    return Event(
        kind=apdu.kind, invoke=apdu.invoke, action="reject", reason=reason,
        outstanding=len(state.outstanding),
    )


def _accept(state, apdu, reason=""):
    state.accepted += 1
    return Event(
        kind=apdu.kind, invoke=apdu.invoke, action="accept", reason=reason,
        outstanding=len(state.outstanding),
    )


def negotiate(state, apdu, policy):
    """Run the association negotiation stage."""
    if not isinstance(state, Association):
        raise MmsError("negotiate needs an association state")
    if not isinstance(policy, Policy):
        raise MmsError("negotiate needs a policy")
    if apdu.kind != "initiate":
        raise MmsError("negotiate needs an initiate apdu")
    if state.phase != "new":
        return _reject(state, apdu, "the association is already established")
    if apdu.version != policy.version:
        return _reject(state, apdu, "protocol version mismatch")
    if any(service not in policy.services for service in apdu.services):
        return _reject(state, apdu, "service list is not a subset of the offer")
    state.version = apdu.version
    state.max_pdu = min(apdu.max_pdu, policy.max_pdu)
    state.services = apdu.services
    state.phase = "active"
    return _accept(state, apdu, "association accepted")


def dispatch(state, apdu, policy):
    """Run one post association APDU through authorization and state."""
    if not isinstance(state, Association):
        raise MmsError("dispatch needs an association state")
    if not isinstance(policy, Policy):
        raise MmsError("dispatch needs a policy")
    if apdu.kind not in ("confirmed", "response", "release", "abort"):
        raise MmsError("dispatch needs a post association apdu")
    if state.phase == "aborted":
        return _reject(state, apdu, "the association was aborted")
    if state.phase == "released":
        return _reject(state, apdu, "the association was released")
    if state.phase == "new":
        return _reject(state, apdu, "the association is not established")
    if apdu.kind == "confirmed":
        if apdu.service not in state.services:
            return _reject(state, apdu, "service was not negotiated")
        if not _allowed(apdu.variable, policy.allow):
            return _reject(state, apdu, "variable is outside the policy")
        if apdu.invoke in state.outstanding:
            return _reject(state, apdu, "invoke identifier is already outstanding")
        if len(state.outstanding) >= policy.max_outstanding:
            return _reject(state, apdu, "too many requests are outstanding")
        state.outstanding.add(apdu.invoke)
        return _accept(state, apdu, "request accepted")
    if apdu.kind == "response":
        if apdu.invoke not in state.outstanding:
            return _reject(state, apdu, "no request is outstanding for this invoke")
        state.outstanding.discard(apdu.invoke)
        return _accept(state, apdu, "response matched to its request")
    if apdu.kind == "release":
        if state.outstanding:
            return _reject(state, apdu, "release needs an empty request window")
        state.phase = "released"
        return _accept(state, apdu, "association released")
    state.phase = "aborted"
    state.outstanding.clear()
    return _accept(state, apdu, "association aborted")


def run_session(lines, policy):
    """Parse and run a full APDU session."""
    policy_doc = policy if isinstance(policy, Policy) else parse_policy(policy)
    state = new_association()
    events = []
    for line in lines:
        apdu = parse_apdu(line)
        if apdu.kind == "initiate":
            events.append(negotiate(state, apdu, policy_doc))
        else:
            events.append(dispatch(state, apdu, policy_doc))
    return Report(
        events=tuple(events),
        accepted=state.accepted,
        rejected=state.rejected,
        phase=state.phase,
        outstanding=len(state.outstanding),
    )


def encode_reply(event):
    """Render one association event as one stable line."""
    return "kind=%s invoke=%d action=%s outstanding=%d" % (
        event.kind, event.invoke, event.action, event.outstanding
    )


def format_events(report):
    """Render each association event with its reason."""
    return "\n".join(
        "%s reason=%s" % (encode_reply(event), event.reason)
        for event in report.events
    )


__all__ = [
    "Apdu",
    "Association",
    "Event",
    "MmsError",
    "Policy",
    "PolicyError",
    "Report",
    "dispatch",
    "encode_reply",
    "format_events",
    "negotiate",
    "new_association",
    "parse_apdu",
    "parse_policy",
    "run_session",
]
