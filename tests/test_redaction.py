# Copyright 2026 Facet contributors
# SPDX-License-Identifier: Apache-2.0

"""Pattern redaction helpers stay available for unstructured text."""

from facet_core.privacy.redaction import redact_row, redact_text


def test_redact_text_replaces_email_and_card() -> None:
    text, hits = redact_text("mail alice@example.com card 4111111111111111")
    assert "[email]" in text
    assert "[card]" in text
    assert {h.kind for h in hits} >= {"email", "card"}


def test_redact_row_only_rewrites_strings() -> None:
    row, hits = redact_row({"email": "bob@example.com", "id": 7})
    assert row["email"] == "[email]"
    assert row["id"] == 7
    assert hits
