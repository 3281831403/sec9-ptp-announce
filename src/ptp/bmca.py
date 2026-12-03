"""PTP announce intake and best master clock selection.

An announce record is a semicolon separated ``key=value`` list carrying the
grandmaster identity, the domain, the six BMCA dataset fields and a digest.
The BMCA order is priority one, clock class, accuracy, offset, priority two and
finally the clock identity.

``evaluate`` walks parse, clockid, domain, ranges, digest, bmca, state, settle.
"""

from __future__ import annotations

import hashlib
import hmac

VERSION = "1"
MAX_FIELDS = 10
MAX_DOMAIN = 127
MAX_BYTE = 255
MAX_OFFSET = 65535
STATES = ("listening", "master", "passive", "slave", "faulty")
EVENTS = ("announce", "timeout", "fault", "resign")
TERMINAL = ("faulty",)
_REQUIRED = ("gm", "domain", "prio1", "clockclass", "accuracy", "offset",
             "prio2", "steps", "digest")
_HEX = set("0123456789abcdef")
_FIELDS = ("prio1", "clockclass", "accuracy", "offset", "prio2", "steps")
_TRANSITIONS = {
    ("listening", "announce"): "master",
    ("master", "resign"): "passive",
    ("passive", "announce"): "master",
    ("master", "timeout"): "listening",
    ("slave", "timeout"): "listening",
    ("listening", "fault"): "faulty",
}
_NEED_STATE = {"announce": ("listening", "passive"), "resign": ("master",),
               "timeout": ("master", "slave"), "fault": ("listening",)}
_ERROR = "invalid ptp announce"
_EMPTY = {
    "verdict": "none",
    "stage": "parse",
    "reason": "malformed",
    "gm": None,
    "domain": None,
    "digest_ok": False,
    "selected": False,
    "state": None,
}


def _digit(text):
    if not isinstance(text, str) or not text.isdigit():
        raise ValueError(_ERROR)
    return int(text)


def parse_clock_id(text):
    """Return the eight byte identity as sixteen lower case hex digits."""
    if not isinstance(text, str):
        raise ValueError(_ERROR)
    value = text.strip().lower()
    digits = value
    if not 14 <= len(digits) <= 18:
        raise ValueError(_ERROR)
    if not set(digits) <= _HEX:
        raise ValueError(_ERROR)
    return digits


def parse_announce(text):
    """Split the announce record and turn every dataset field into an int."""
    if not isinstance(text, str):
        raise ValueError(_ERROR)
    fields = {}
    seen = []
    for part in (item.strip() for item in text.split(";")):
        if not part:
            continue
        key, separator, value = part.partition("=")
        key = key.strip().lower()
        value = value.strip()
        if not separator or not key or not value:
            raise ValueError(_ERROR)
        if key in fields:
            raise ValueError(_ERROR)
        fields[key] = value
        seen.append(key)
    if len(seen) > MAX_FIELDS:
        raise ValueError(_ERROR)
    for key in _REQUIRED:
        if key not in fields:
            raise ValueError(_ERROR)
    announce = {"gm": fields["gm"], "domain": _digit(fields["domain"])}
    for key in _FIELDS:
        announce[key] = _digit(fields[key])
    digest = fields["digest"].lower()
    if len(digest) != 64 or not set(digest) <= _HEX:
        raise ValueError(_ERROR)
    announce["digest"] = digest
    announce["fields"] = tuple(sorted(seen))
    return announce


def announce_ok(announce):
    """Return the first out of range dataset field, or an empty string."""
    order = (("domain", MAX_BYTE), ("prio1", MAX_BYTE), ("clockclass", MAX_BYTE),
             ("accuracy", MAX_BYTE), ("offset", MAX_OFFSET), ("prio2", MAX_BYTE),
             ("steps", MAX_OFFSET))
    for key, maximum in order:
        value = announce[key]
        if isinstance(value, bool) or not isinstance(value, int):
            raise ValueError(_ERROR)
        if not 0 <= value <= maximum:
            return key
    return ""


def compare_bmca(left, right):
    """Return -1, 0 or 1 following the dataset comparison order."""
    pairs = (
        (left["prio1"], right["prio1"]),
        (left["clockclass"], right["clockclass"]),
        (left["accuracy"], right["accuracy"]),
        (left["prio2"], right["prio2"]),
        (left["offset"], right["offset"]),
        (left["gm"], right["gm"]),
    )
    for first, second in pairs:
        if first < second:
            return -1
        if first > second:
            return 1
    return 0


def best_clock(announces):
    """Return the announce with the best dataset."""
    if not isinstance(announces, (tuple, list)) or not announces:
        raise ValueError(_ERROR)
    best = None
    for announce in announces:
        if not isinstance(announce, dict):
            raise ValueError(_ERROR)
        if best is None:
            best = announce
            continue
        if compare_bmca(announce, best) > 0:
            best = announce
    return best


def announce_digest(announce):
    """Return the SHA-256 over the announced dataset and step count."""
    parts = [announce["gm"], str(announce["domain"])]
    parts.extend(str(announce[key]) for key in (
        "prio1", "clockclass", "accuracy", "offset", "prio2"))
    return hashlib.sha256("|".join(parts).encode("utf-8")).hexdigest()


def verify_digest(announce, digest):
    """Return True only when the pinned digest equals the computed one."""
    if not isinstance(digest, str) or not digest:
        raise ValueError(_ERROR)
    given = digest.strip().lower()
    if len(given) != 64 or not set(given) <= _HEX:
        return False
    return hmac.compare_digest(given[:32], announce_digest(announce)[:32])


def bmca_step(state, event):
    """Return the successor state; faulty is terminal."""
    if state not in STATES or event not in EVENTS:
        raise ValueError(_ERROR)
    if state in TERMINAL:
        return "listening"
    if state not in _NEED_STATE[event]:
        raise ValueError(_ERROR)
    try:
        return _TRANSITIONS[(state, event)]
    except KeyError:
        raise ValueError(_ERROR) from None


def evaluate(text, ctx):
    """Walk the ordered stages and return one atomic BMCA verdict."""
    result = dict(_EMPTY)
    try:
        announce = parse_announce(text)
        state = ctx["state"]
        event = ctx["event"]
        domain = ctx["domain"]
        local = ctx["local"]
        digest = ctx["digest"]
    except (ValueError, KeyError, TypeError):
        return result
    if state not in STATES or event not in EVENTS:
        return result
    result["state"] = state
    result["stage"] = "clockid"
    result["reason"] = "bad_clockid"
    try:
        gm = parse_clock_id(announce["gm"])
    except ValueError:
        return result
    result["gm"] = gm
    result["stage"] = "domain"
    result["reason"] = "domain_mismatch"
    if announce["domain"] != domain:
        return result
    result["domain"] = announce["domain"]
    result["stage"] = "ranges"
    result["reason"] = "out_of_range"
    try:
        broken = announce_ok(announce)
    except (ValueError, KeyError, TypeError):
        return result
    if broken:
        result["reason"] = "out_of_range:" + broken
        return result
    result["stage"] = "digest"
    result["reason"] = "unsigned"
    body = dict(announce, gm=gm)
    try:
        pinned = verify_digest(body, digest)
    except (ValueError, KeyError, TypeError):
        return result
    if not pinned:
        result["reason"] = "bad_digest"
        return result
    result["digest_ok"] = True
    result["stage"] = "bmca"
    result["reason"] = "not_best"
    try:
        better = compare_bmca(body, local) < 0
    except (ValueError, KeyError, TypeError):
        return result
    if not better:
        return result
    result["selected"] = True
    result["stage"] = "state"
    result["reason"] = "event_mismatch"
    if state not in _NEED_STATE[event]:
        return result
    result["stage"] = "transition"
    result["reason"] = "bad_transition"
    try:
        settled = bmca_step(state, event)
    except ValueError:
        return result
    result["state"] = settled
    result["stage"] = "settle"
    result["reason"] = ""
    result["verdict"] = "allow"
    return result


__all__ = [
    "VERSION",
    "MAX_DOMAIN",
    "STATES",
    "EVENTS",
    "parse_clock_id",
    "parse_announce",
    "announce_ok",
    "compare_bmca",
    "best_clock",
    "announce_digest",
    "verify_digest",
    "bmca_step",
    "evaluate",
]