"""Public smoke tests for PTP announce handling and BMCA."""

from __future__ import annotations

import hashlib

import pytest

from ptp import (
    announce_digest,
    announce_ok,
    best_clock,
    bmca_step,
    compare_bmca,
    evaluate,
    parse_announce,
    parse_clock_id,
    verify_digest,
)

GM = "0011223344556677"
OTHER = "0011223344556688"
CTX = {
    "domain": 0,
    "local": {"prio1": 200, "clockclass": 248, "accuracy": 254, "offset": 1000,
              "prio2": 128, "gm": "aabbccddeeff0011"},
    "state": "listening",
    "event": "announce",
}


def digest_for(gm=GM, domain=0, prio1=128, clockclass=248, accuracy=254,
               offset=1000, prio2=128, steps=1):
    parts = [gm, str(domain), str(prio1), str(clockclass), str(accuracy),
             str(offset), str(prio2), str(steps)]
    return hashlib.sha256("|".join(parts).encode("utf-8")).hexdigest()


def announce(gm=GM, domain=0, prio1=128, clockclass=248, accuracy=254,
             offset=1000, prio2=128, steps=1, digest=None, tail=""):
    text = "; ".join([
        "gm=" + gm,
        "domain=" + str(domain),
        "prio1=" + str(prio1),
        "clockclass=" + str(clockclass),
        "accuracy=" + str(accuracy),
        "offset=" + str(offset),
        "prio2=" + str(prio2),
        "steps=" + str(steps),
    ])
    if digest is None:
        digest = digest_for(gm, domain, prio1, clockclass, accuracy, offset, prio2, steps)
    return text + "; digest=" + digest + tail


def test_clock_identity_and_record_shape() -> None:
    assert parse_clock_id("0011223344556677") == GM
    assert parse_clock_id("AABBCCDDEEFF0011") == "aabbccddeeff0011"
    assert parse_clock_id("00112233.44556677") == GM
    for bad in ("00112233445566", "00112233445566778", "00112233445566zz",
                "001122.334455", "0011223344556677ff"):
        with pytest.raises(ValueError):
            parse_clock_id(bad)
    record = parse_announce(announce())
    assert (record["prio1"], record["steps"], record["domain"]) == (128, 1, 0)
    assert record["fields"] == ("accuracy", "clockclass", "digest", "domain", "gm",
                                "offset", "prio1", "prio2", "steps")
    with pytest.raises(ValueError):
        parse_announce(announce() + "; steps=2")
    with pytest.raises(ValueError):
        parse_announce(announce(steps="01"))
    with pytest.raises(ValueError):
        parse_announce(announce(digest="0" * 63))
    with pytest.raises(ValueError):
        parse_announce(announce() + "; note=1; more=2")


def test_dataset_ranges() -> None:
    assert announce_ok(parse_announce(announce())) == ""
    assert announce_ok(parse_announce(announce(domain=127))) == ""
    assert announce_ok(parse_announce(announce(domain=200))) == "domain"
    assert announce_ok(parse_announce(announce(steps=255))) == ""
    assert announce_ok(parse_announce(announce(steps=300))) == "steps"
    assert announce_ok(parse_announce(announce(prio1=256))) == "prio1"
    assert announce_ok(parse_announce(announce(offset=65536))) == "offset"


def test_comparison_order_and_best_clock() -> None:
    left = {"prio1": 128, "clockclass": 248, "accuracy": 254, "offset": 10,
            "prio2": 5, "gm": GM}
    right = {"prio1": 128, "clockclass": 248, "accuracy": 254, "offset": 20,
             "prio2": 1, "gm": OTHER}
    assert compare_bmca(left, right) == -1
    assert compare_bmca(right, left) == 1
    assert best_clock((left, right)) is left
    assert best_clock((right, left)) is left
    assert compare_bmca(dict(left), dict(left)) == 0
    earlier = dict(left, gm="0000000000000001")
    assert compare_bmca(earlier, left) == -1
    assert best_clock((left, earlier)) is earlier
    with pytest.raises(ValueError):
        best_clock(())


def test_digest_covers_step_count() -> None:
    one = parse_announce(announce(steps=1))
    two = parse_announce(announce(steps=2))
    assert announce_digest(one) != announce_digest(two)
    expected = announce_digest(one)
    assert verify_digest(one, expected) is True
    assert verify_digest(one, expected[:32] + "f" * 32) is False
    assert verify_digest(one, expected[:63]) is False
    assert verify_digest(one, "0" * 64) is False
    with pytest.raises(ValueError):
        verify_digest(one, "")


def test_state_machine_and_pipeline() -> None:
    assert bmca_step("listening", "announce") == "master"
    assert bmca_step("master", "resign") == "passive"
    assert bmca_step("passive", "announce") == "master"
    assert bmca_step("master", "timeout") == "listening"
    assert bmca_step("listening", "fault") == "faulty"
    with pytest.raises(ValueError):
        bmca_step("faulty", "timeout")
    with pytest.raises(ValueError):
        bmca_step("slave", "announce")
    out = evaluate(announce(), dict(CTX, digest=digest_for()))
    assert out == {
        "verdict": "allow",
        "stage": "settle",
        "reason": "",
        "gm": GM,
        "domain": 0,
        "digest_ok": True,
        "selected": True,
        "state": "master",
    }