"""Unit tests for core.drain (pure-Python Drain log template miner)."""

from __future__ import annotations

import pytest

from core.drain import DrainParser, LogTemplate, extract_log_templates


def test_drain_collapses_variable_tokens_into_single_template() -> None:
    messages = [
        "POST /api/v1/auth/login failed for user admin from 185.220.101.42",
        "POST /api/v1/auth/login failed for user root from 45.155.205.233",
        "POST /api/v1/auth/login failed for user deploy from 194.163.183.129:8443",
    ]
    ids, patterns, summary = extract_log_templates(messages)

    assert len(set(ids)) == 1
    assert ids[0] == "TPL-0001"
    assert len(set(patterns)) == 1
    assert patterns[0] == "POST /api/v1/auth/login failed for user <*> from <IP>"
    assert summary == [
        LogTemplate(
            template_id="TPL-0001",
            pattern="POST /api/v1/auth/login failed for user <*> from <IP>",
            count=3,
        )
    ]


def test_drain_premasks_uuid_hex_numbers_and_query_params() -> None:
    parser = DrainParser()
    msgs = [
        "GET /api/v1/payments/status/txn_8a3f?retry=1&source=mobile took 142ms",
        "GET /api/v1/payments/status/txn_99bc01?retry=3&source=web took 980ms",
        "Session 550e8400-e29b-41d4-a716-446655440000 closed ptr=0x7ffe2b10 code=200",
        "Session 123e4567-e89b-12d3-a456-426614174000 closed ptr=0xdeadbeef code=503",
    ]
    ids, patterns = parser.extract_templates(msgs)

    assert ids[0] == ids[1] == "TPL-0001"
    assert ids[2] == ids[3] == "TPL-0002"
    assert "<HEX>" in patterns[0]
    assert "<NUM>" in patterns[0]
    assert "retry=<*>" in patterns[0]
    assert "<UUID>" in patterns[2]
    assert "ptr=<HEX>" in patterns[2]
    assert "code=<NUM>" in patterns[2]


def test_drain_separates_structurally_distinct_formats_and_is_deterministic() -> None:
    batch = [
        "GET /api/v1/health",
        "FATAL: remaining connection slots are reserved for non-replication superuser connections",
        "ProcessRestock job_id=4821",
        "ProcessRestock job_id=9104",
        "GET /api/v1/health",
    ]
    ids_a, pats_a, sum_a = extract_log_templates(batch)
    ids_b, pats_b, sum_b = extract_log_templates(batch)

    assert ids_a == ids_b
    assert pats_a == pats_b
    assert sum_a == sum_b
    assert len(sum_a) == 3
    # Sorted by count DESC, template_id ASC: TPL-0001 (2), TPL-0003 (2), TPL-0002 (1)
    assert [t.count for t in sum_a] == [2, 2, 1]
    assert [t.template_id for t in sum_a] == ["TPL-0001", "TPL-0003", "TPL-0002"]


def test_drain_empty_messages_and_deduplication_counts() -> None:
    parser = DrainParser()
    assert parser.extract_templates([]) == ([], [])

    ids, patterns = parser.extract_templates(["", "   ", "GET /ping", ""])
    assert ids[0] == ids[1] == ids[3] == "TPL-0001"
    assert patterns[0] == ""
    assert ids[2] == "TPL-0002"
    templates = parser.get_templates()
    assert templates[0] == LogTemplate(template_id="TPL-0001", pattern="", count=3)
    assert templates[1] == LogTemplate(template_id="TPL-0002", pattern="GET /ping", count=1)
    assert len(parser.get_templates(top_n=1)) == 1


def test_drain_respects_max_clusters_limit_and_validates_args() -> None:
    parser = DrainParser(max_clusters=3)
    distinct_messages = [
        "alpha one",
        "beta two three",
        "gamma four five six",
        "delta seven eight nine ten",
        "epsilon eleven twelve thirteen fourteen fifteen",
    ]
    for msg in distinct_messages:
        tpl_id, _ = parser.add_message(msg)
        assert tpl_id.startswith("TPL-")

    templates = parser.get_templates()
    assert len(templates) <= 3
    assert sum(t.count for t in templates) == len(distinct_messages)

    with pytest.raises(ValueError):
        DrainParser(depth=2)
    with pytest.raises(ValueError):
        DrainParser(sim_threshold=1.5)
    with pytest.raises(ValueError):
        DrainParser(max_clusters=0)
