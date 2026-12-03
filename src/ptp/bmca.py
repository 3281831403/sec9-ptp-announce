"""PTP announce intake and best master clock selection.

An announce record is a semicolon separated ``key=value`` list carrying the
grandmaster identity, the domain, the six BMCA dataset fields and a digest.
The BMCA order is priority one, clock class, accuracy, offset variance,
priority two and finally the clock identity.

``evaluate`` walks the ordered intake stages: parse, clock identity, domain,
range checks, digest verification, BMCA comparison, state transition and
settle.  A failure at one stage never enters the next one; the verdict keeps
only the markers already fixed by earlier stages.
"""

from __future__ import annotations

import hashlib
import hmac
import re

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
_DECIMAL = re.compile(r"[0-9]+\Z")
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
    """Parse a strictly decimal field: ASCII digits only, no leading zero."""
    if not isinstance(text, str) or _DECIMAL.fullmatch(text) is None:
        raise ValueError(_ERROR)
    if len(text) > 1 and text[0] == "0":
        raise ValueError(_ERROR)
    return int(text)


def parse_clock_id(text):
    """Return the eight byte identity as sixteen lower case hex digits.

    The bare form is exactly sixteen hex digits.  The folded form is two
    groups of eight hex digits joined by a single dot (``xxxxxxxx.yyyyyyyy``);
    both forms are accepted case insensitively and always normalised to the
    lowercase sixteen digit bare string.
    """
    if not isinstance(text, str):
        raise ValueError(_ERROR)
    value = text.strip()
    if not value:
        raise ValueError(_ERROR)
    if "." in value:
        groups = value.split(".")
        if len(groups) != 2 or any(len(group) != 8 for group in groups):
            raise ValueError(_ERROR)
        digits = groups[0] + groups[1]
    else:
        digits = value
        if len(digits) != 16:
            raise ValueError(_ERROR)
    if any(ch not in _HEX for ch in digits.lower()):
        raise ValueError(_ERROR)
    return digits.lower()


def parse_announce(text):
    """Split the announce record and turn every dataset field into an int."""
    if not isinstance(text, str):
        raise ValueError(_ERROR)
    fields = {}
    seen = []
    for part in (item.strip() for item in text.split(";")):
        if not part:
            # A trailing or doubled separator leaves an empty segment, which
            # carries no key/value and is not counted as a segment.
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
    """Return the first out of range dataset field, or an empty string.

    domain is 0..127; prio1, clockclass, accuracy, prio2 and steps are
    0..255; offset variance is 0..65535.
    """
    order = (("domain", MAX_DOMAIN), ("prio1", MAX_BYTE), ("clockclass", MAX_BYTE),
             ("accuracy", MAX_BYTE), ("offset", MAX_OFFSET), ("prio2", MAX_BYTE),
             ("steps", MAX_BYTE))
    for key, maximum in order:
        value = announce[key]
        if isinstance(value, bool) or not isinstance(value, int):
            raise ValueError(_ERROR)
        if not 0 <= value <= maximum:
            return key
    return ""


def _gm_key(value):
    """Canonical comparison/digest key for a clock identity.

    Valid identities (bare or dotted, any case) fold to the lowercase bare
    sixteen hex string; an already malformed value is lower-cased as a last
    resort so standalone comparators keep a total ordering.  Intake never
    reaches comparison with an unchecked identity because the clockid stage
    runs first.
    """
    if isinstance(value, str):
        try:
            return parse_clock_id(value)
        except ValueError:
            return value.lower()
    return value


def compare_bmca(left, right):
    """Return -1, 0 or 1 following the fixed BMCA comparison order.

    Priority one, clock class, accuracy, offset variance and priority two
    are compared in that order (offset must precede priority two); the clock
    identity is the final tie breaker.  The smaller record is the better one.
    """
    pairs = (
        (left["prio1"], right["prio1"]),
        (left["clockclass"], right["clockclass"]),
        (left["accuracy"], right["accuracy"]),
        (left["offset"], right["offset"]),
        (left["prio2"], right["prio2"]),
        (_gm_key(left["gm"]), _gm_key(right["gm"])),
    )
    for first, second in pairs:
        if first < second:
            return -1
        if first > second:
            return 1
    return 0


def best_clock(announces):
    """Return the best (minimum BMCA) candidate, independent of input order."""
    if isinstance(announces, (dict, str, bytes)) or not hasattr(announces, "__iter__"):
        raise ValueError(_ERROR)
    try:
        candidates = list(announces)
    except TypeError:
        raise ValueError(_ERROR) from None
    if not candidates:
        raise ValueError(_ERROR)
    best = None
    for announce in candidates:
        if not isinstance(announce, dict):
            raise ValueError(_ERROR)
        if best is None or compare_bmca(announce, best) < 0:
            best = announce
    return best


def announce_digest(announce):
    """Return SHA-256 over the identity, domain, five dataset fields and steps.

    The eight canonical decimal/hex parts are joined with ``|``; the step
    count is covered so a steps change without a matching digest change is
    detectable.
    """
    parts = [_gm_key(announce["gm"]), str(announce["domain"])]
    parts.extend(str(announce[key]) for key in (
        "prio1", "clockclass", "accuracy", "offset", "prio2", "steps"))
    return hashlib.sha256("|".join(parts).encode("utf-8")).hexdigest()


def verify_digest(announce, digest):
    """Return True only when the full 64 hex digest equals the computed one.

    Comparison is case insensitive and requires all sixty four hex digits to
    match as a whole; a malformed supplied digest yields False except for an
    empty/non-string argument, which is a caller error and raises ValueError.
    """
    if not isinstance(digest, str) or not digest:
        raise ValueError(_ERROR)
    given = digest.strip().lower()
    if len(given) != 64 or not set(given) <= _HEX:
        return False
    return hmac.compare_digest(given, announce_digest(announce))


def bmca_step(state, event):
    """Return the successor state for one event; faulty is a terminal state."""
    if state not in STATES or event not in EVENTS:
        raise ValueError(_ERROR)
    if state in TERMINAL:
        # A faulty clock never migrates on any event.
        raise ValueError(_ERROR)
    if state not in _NEED_STATE[event]:
        raise ValueError(_ERROR)
    return _TRANSITIONS[(state, event)]


def evaluate(text, ctx):
    """Walk the ordered intake stages and return one atomic verdict."""
    result = dict(_EMPTY)
    try:
        announce = parse_announce(text)
        state = ctx["state"]
        event = ctx["event"]
        domain = ctx["domain"]
        local = ctx["local"]
    except (ValueError, KeyError, TypeError):
        return result
    if state not in STATES or event not in EVENTS:
        return result
    # Stage 1 after parse: clock identity.  Only the incoming state marker is
    # published so far; gm stays None until the identity is accepted.
    result["state"] = state
    result["stage"] = "clockid"
    result["reason"] = "bad_clockid"
    try:
        gm = parse_clock_id(announce["gm"])
    except ValueError:
        return result
    result["gm"] = gm
    # Stage 2: domain membership.
    result["stage"] = "domain"
    result["reason"] = "domain_mismatch"
    if announce["domain"] != domain:
        return result
    result["domain"] = announce["domain"]
    # Stage 3: value ranges.
    result["stage"] = "ranges"
    result["reason"] = "out_of_range"
    try:
        broken = announce_ok(announce)
    except (ValueError, KeyError, TypeError):
        return result
    if broken:
        result["reason"] = "out_of_range:" + broken
        return result
    # Stage 4: digest.  The digest carried by the announce must verify over
    # the canonical fields (steps included); a context supplied pin, when
    # present, must agree with it as well.
    result["stage"] = "digest"
    result["reason"] = "unsigned"
    body = dict(announce, gm=gm)
    try:
        pinned = verify_digest(body, announce["digest"])
        ctx_digest = ctx.get("digest")
        if pinned and ctx_digest is not None:
            pinned = verify_digest(body, ctx_digest)
    except (ValueError, KeyError, TypeError):
        return result
    if not pinned:
        result["reason"] = "bad_digest"
        return result
    result["digest_ok"] = True
    # Stage 5: BMCA comparison against the local clock; the announce must be
    # strictly better (smaller) to be selected.
    result["stage"] = "bmca"
    result["reason"] = "not_best"
    try:
        better = compare_bmca(body, local) < 0
    except (ValueError, KeyError, TypeError):
        return result
    if not better:
        return result
    result["selected"] = True
    # Stage 6: state/event legality, then the transition and settle.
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
    "MAX_FIELDS",
    "MAX_DOMAIN",
    "MAX_BYTE",
    "MAX_OFFSET",
    "STATES",
    "EVENTS",
    "TERMINAL",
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
