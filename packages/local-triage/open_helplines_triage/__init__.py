# SPDX-License-Identifier: Apache-2.0
"""Local, encrypted triage scaffold for crisis-counselling notes.

Design contract (see ARCHITECTURE_DRAFT v0.3):

* loopback-only by default, egress refused in-process and verified at startup;
* field-level AES-256-GCM with a Keychain/file/env KEK and per-case DEKs;
* original bytes kept, unknown fields kept, legacy ``.hwp`` answered with a
  conversion request instead of an unmaintained AGPL parser;
* deterministic triage with a fixed emergency banner; nothing is dialled.
"""

from __future__ import annotations

__version__ = "0.1.0"

__all__ = ["__version__"]
