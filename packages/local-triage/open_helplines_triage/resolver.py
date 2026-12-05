# SPDX-License-Identifier: Apache-2.0
"""Emergency numbers — fixed constants, never registry lookups (D4, D5).

The open-helplines registry deliberately does not carry 119/112 (its SAFETY
policy says emergency services are called first, not looked up), and 109 is a
consortium of the Ministry of Health and Welfare and the Korea Foundation for
Suicide Prevention. These values are compiled in, so the banner still shows them
when the database, the model and the network are all unavailable.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass


@dataclass(frozen=True)
class EmergencyContact:
    number: str
    label_ko: str
    operators: tuple[str, ...]
    role: str


EMERGENCY_CONTACTS: tuple[EmergencyContact, ...] = (
    EmergencyContact(
        number="109",
        label_ko="자살예방 상담전화",
        operators=("보건복지부", "한국생명존중희망재단"),
        role="suicide_crisis",
    ),
    EmergencyContact(
        number="119",
        label_ko="소방·구급 (응급)",
        operators=("소방청",),
        role="emergency_medical",
    ),
    EmergencyContact(
        number="112",
        label_ko="경찰 (긴급 신고)",
        operators=("경찰청",),
        role="police",
    ),
)

EMERGENCY_NUMBERS: tuple[str, ...] = tuple(contact.number for contact in EMERGENCY_CONTACTS)


def safety_banner() -> list[dict[str, object]]:
    """Banner content for the UI: number, operator, and "a person presses it"."""
    banner: list[dict[str, object]] = []
    for contact in EMERGENCY_CONTACTS:
        entry = asdict(contact)
        entry["operators"] = list(contact.operators)
        entry["requires_human_action"] = True
        banner.append(entry)
    return banner
