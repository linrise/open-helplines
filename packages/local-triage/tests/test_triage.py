# SPDX-License-Identifier: Apache-2.0
from __future__ import annotations

import json
from pathlib import Path

import pytest

from open_helplines_triage.resolver import EMERGENCY_CONTACTS, EMERGENCY_NUMBERS, safety_banner
from open_helplines_triage.triage import Classifier, escalate, load_rules

ROOT = Path(__file__).resolve().parents[1]
REPO = ROOT.parents[1]


def make_classifier() -> Classifier:
    return Classifier(
        load_rules(ROOT / "config" / "risk_rules.toml"),
        negation_window=12,
        passed_tense_window=24,
    )


def test_emergency_numbers_are_fixed_constants():
    assert EMERGENCY_NUMBERS == ("109", "119", "112")
    assert EMERGENCY_CONTACTS[0].operators == ("보건복지부", "한국생명존중희망재단")
    banner = safety_banner()
    assert [entry["number"] for entry in banner] == ["109", "119", "112"]
    assert all(entry["requires_human_action"] is True for entry in banner)


def test_emergency_numbers_are_not_in_the_registry_data():
    registry = REPO / "data" / "countries"
    if not registry.exists():  # pragma: no cover - standalone package checkout
        pytest.skip("registry data not present")
    for path in registry.glob("*/helplines.json"):
        data = json.loads(path.read_text(encoding="utf-8"))
        for record in data.get("records", []):
            for contact in record.get("contacts", []):
                number = str(contact.get("number", ""))
                assert number not in {"+82119", "+82112"}


def test_urgent_signal():
    result = make_classifier().classify("요즘 죽고 싶다는 생각이 들어요")
    assert result.band == "urgent"
    assert "suicidal_ideation" in result.terms
    assert any(not match.negated for match in result.matches)


def test_negation_cancels_the_band():
    result = make_classifier().classify("죽고 싶지 않아요. 그냥 힘들어요.")
    assert result.band == "routine"
    assert any(match.negated for match in result.matches)


def test_passed_tense_downgrades():
    result = make_classifier().classify("작년에 죽고 싶다고 했었어요. 지금은 괜찮아요.")
    assert result.band == "elevated"
    assert any(match.historical for match in result.matches)


def test_routine_text():
    result = make_classifier().classify("오늘은 날씨가 좋네요.")
    assert result.band == "routine"
    assert result.terms == []


class BadModel:
    def suggest_band(self, text: str) -> str:
        return "definitely-not-a-band"


class CalmModel:
    def suggest_band(self, text: str) -> str:
        return "routine"


class LoudModel:
    def suggest_band(self, text: str) -> str:
        return "urgent"


def test_model_parse_failure_escalates():
    classifier = Classifier(
        load_rules(ROOT / "config" / "risk_rules.toml"),
        negation_window=12,
        passed_tense_window=24,
        model=BadModel(),
    )
    result = classifier.classify("그냥 평범한 문장")
    assert result.model_parse_failed is True
    assert result.band == "elevated"


def test_model_cannot_lower_the_rule_band():
    classifier = Classifier(
        load_rules(ROOT / "config" / "risk_rules.toml"),
        negation_window=12,
        passed_tense_window=24,
        model=CalmModel(),
    )
    assert classifier.classify("죽고 싶어요").band == "urgent"


def test_model_may_raise_the_band():
    classifier = Classifier(
        load_rules(ROOT / "config" / "risk_rules.toml"),
        negation_window=12,
        passed_tense_window=24,
        model=LoudModel(),
    )
    assert classifier.classify("평범한 문장").band == "urgent"


def test_escalate_stops_at_the_top():
    assert escalate("routine") == "elevated"
    assert escalate("elevated") == "urgent"
    assert escalate("urgent") == "urgent"


def test_public_view_has_no_score_or_diagnosis():
    public = make_classifier().classify("죽고 싶어요").to_public()
    assert set(public) == {"band", "terms", "actions", "matches"}
    assert "diagnosis" not in json.dumps(public)
    assert all(action["requires_human_action"] for action in public["actions"])
