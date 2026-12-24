"""Regression tests for the narrow RCE-only research task filter."""
from hunter350.autonomous import RCE_ONLY_CLASSES, _rce_only_tasks


def test_rce_only_filter_keeps_only_server_execution_classes():
    rows = [
        {"class": "command_injection"},
        {"class": "template_injection"},
        {"class": "deserialization"},
        {"class": "sql_injection"},
        {"class": "ssrf"},
        {"class": "xss"},
        {"class": "COMMAND_INJECTION"},
        "not-a-task",
    ]

    assert RCE_ONLY_CLASSES == {
        "command_injection", "template_injection", "deserialization",
    }
    assert [row["class"] for row in _rce_only_tasks(rows)] == [
        "command_injection", "template_injection", "deserialization",
        "COMMAND_INJECTION",
    ]


def test_rce_only_filter_does_not_mutate_historical_task_rows():
    task = {"class": "sql_injection", "status": "historical"}
    assert _rce_only_tasks([task]) == []
    assert task == {"class": "sql_injection", "status": "historical"}
