# SPDX-License-Identifier: Apache-2.0
"""Deterministic triage, model-assisted only upward.

Rules decide; a model may *propose* a higher band and nothing else. The model's
answer is parsed as a strict enum, never used to generate text for the user, and
a parse failure escalates rather than de-escalates. The result never dials or
sends anything: next actions are rendered for a human to press.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Protocol

try:  # Python 3.11+
    import tomllib
except ModuleNotFoundError:  # pragma: no cover - 3.10 only
    import tomli as tomllib  # type: ignore[no-redef]

from .errors import Codes, TriageError
from .resolver import safety_banner

BANDS = ("routine", "elevated", "urgent")
_RANK = {band: index for index, band in enumerate(BANDS)}


def highest(band: str, other: str) -> str:
    return band if _RANK[band] >= _RANK[other] else other


def escalate(band: str) -> str:
    index = min(_RANK[band] + 1, len(BANDS) - 1)
    return BANDS[index]


@dataclass(frozen=True)
class Rule:
    id: str
    band: str
    terms: tuple[str, ...]
    patterns: tuple[re.Pattern[str], ...]
    negations: tuple[re.Pattern[str], ...]
    past_markers: tuple[str, ...]


@dataclass(frozen=True)
class Match:
    rule_id: str
    band: str
    negated: bool
    historical: bool


@dataclass
class TriageResult:
    band: str
    terms: list[str] = field(default_factory=list)
    matches: list[Match] = field(default_factory=list)
    actions: list[dict[str, Any]] = field(default_factory=list)
    model_used: bool = False
    model_parse_failed: bool = False

    def to_public(self) -> dict[str, Any]:
        """What the operator screen may show: no score, no diagnosis."""
        return {
            "band": self.band,
            "terms": self.terms,
            "actions": self.actions,
            "matches": [
                {"rule": match.rule_id, "band": match.band, "negated": match.negated,
                 "historical": match.historical}
                for match in self.matches
            ],
        }


class ModelAssist(Protocol):
    def suggest_band(self, text: str) -> str: ...


class NullModelAssist:
    """Default: no model, no network. Rules stand alone."""

    def suggest_band(self, text: str) -> str:  # pragma: no cover - trivial
        return ""


def load_rules(path: Path) -> tuple[Rule, ...]:
    if not path.is_file():
        raise TriageError(Codes.CONFIG_MISSING, detail={"key": "triage.rules_file"})
    try:
        raw = tomllib.loads(path.read_text(encoding="utf-8"))
    except tomllib.TOMLDecodeError as exc:
        raise TriageError(Codes.CONFIG_INVALID, detail={"key": "risk_rules"}) from exc
    rules: list[Rule] = []
    for entry in raw.get("rules", []):
        band = str(entry["band"])
        if band not in BANDS:
            raise TriageError(Codes.CONFIG_INVALID, detail={"key": "risk_rules.band"})
        rules.append(
            Rule(
                id=str(entry["id"]),
                band=band,
                terms=tuple(str(term) for term in entry.get("terms", ())),
                patterns=tuple(re.compile(str(p)) for p in entry.get("patterns", ())),
                negations=tuple(re.compile(str(n)) for n in entry.get("negations", ())),
                past_markers=tuple(str(marker) for marker in entry.get("past_markers", ())),
            )
        )
    if not rules:
        raise TriageError(Codes.CONFIG_INVALID, detail={"key": "risk_rules"})
    return tuple(rules)


class Classifier:
    def __init__(
        self,
        rules: Iterable[Rule],
        *,
        negation_window: int,
        passed_tense_window: int,
        model: ModelAssist | None = None,
    ) -> None:
        self._rules = tuple(rules)
        self._negation_window = negation_window
        self._past_window = passed_tense_window
        self._model = model or NullModelAssist()

    def classify(self, text: str) -> TriageResult:
        result = TriageResult(band="routine")
        for rule in self._rules:
            for pattern in rule.patterns:
                for match in pattern.finditer(text):
                    sentence_start = max(0, match.start() - self._past_window)
                    sentence_end = min(len(text), match.end() + self._past_window)
                    context = text[sentence_start:sentence_end]
                    neg_start = max(0, match.start() - self._negation_window)
                    neg_end = min(len(text), match.end() + self._negation_window)
                    neg_context = text[neg_start:neg_end]
                    negated = any(
                        neg.search(neg_context) or neg.search(text[match.start() : match.end()])
                        for neg in rule.negations
                    )
                    historical = any(marker in context for marker in rule.past_markers)
                    band = rule.band
                    if historical:
                        band = "elevated" if band == "urgent" else "routine"
                    if negated:
                        band = "routine"
                    result.matches.append(
                        Match(rule.id, band, negated=negated, historical=historical)
                    )
                    if band != "routine":
                        result.band = highest(result.band, band)
                    for term in rule.terms:
                        if term not in result.terms:
                            result.terms.append(term)

        suggestion = self._model.suggest_band(text)
        if suggestion:
            result.model_used = True
            if suggestion in BANDS:
                result.band = highest(result.band, suggestion)
            else:
                result.model_parse_failed = True
                result.band = escalate(result.band)

        result.actions = safety_banner()
        return result
