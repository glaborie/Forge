from __future__ import annotations

from pathlib import Path

import pytest

from forge_datasets import CandidateError, CandidateQueue, Dataset, GoldenCase


def case(input_text: str = "Refund window?", expected: str = "30 days") -> GoldenCase:
    return GoldenCase(input=input_text, expected=expected, context="Within 30 days.")


def test_a_failed_trace_is_promoted_as_a_pending_candidate(tmp_path: Path) -> None:
    queue = CandidateQueue(tmp_path / "candidates.jsonl")

    candidate = queue.promote(case(), trace_id="trace-1", failure="hallucinated late fee")

    assert candidate.id == "trace-1"
    assert candidate.status == "pending"
    assert candidate.case.id == "trace-trace-1"
    assert candidate.case.source == "trace:trace-1"
    assert [item.id for item in queue.candidates("pending")] == ["trace-1"]


def test_reviewer_rejection_keeps_a_candidate_out_of_the_dataset(tmp_path: Path) -> None:
    queue = CandidateQueue(tmp_path / "candidates.jsonl")
    queue.promote(case(), trace_id="trace-1", failure="wrong answer")

    rejected = queue.reject("trace-1", reviewer="alice")

    assert rejected.status == "rejected"
    assert rejected.reviewer == "alice"
    assert queue.approved_cases() == []
    dataset = Dataset()
    assert queue.merge_approved(dataset) == []
    assert dataset.cases == []


def test_approved_cases_join_the_next_regression_dataset_idempotently(tmp_path: Path) -> None:
    queue = CandidateQueue(tmp_path / "candidates.jsonl")
    queue.promote(case("first", "one"), trace_id="trace-1", failure="missed point")
    queue.promote(case("second", "two"), trace_id="trace-2", failure="hallucinated")
    approved = queue.approve("trace-1", reviewer="alice")
    queue.reject("trace-2", reviewer="bob")

    dataset = (
        Dataset.load(tmp_path / "golden.json") if (tmp_path / "golden.json").exists() else Dataset()
    )
    added = queue.merge_approved(dataset)
    assert [item.input for item in added] == ["first"]
    assert [item.id for item in dataset.cases] == ["trace-trace-1"]
    assert approved.reviewer == "alice"

    assert queue.merge_approved(dataset) == []
    path = tmp_path / "golden.json"
    assert dataset.save(path) == 1
    loaded = Dataset.load(path)
    assert [item.input for item in loaded.cases] == ["first"]


def test_unknown_or_already_reviewed_candidates_are_rejected(tmp_path: Path) -> None:
    queue = CandidateQueue(tmp_path / "candidates.jsonl")
    queue.promote(case(), trace_id="trace-1")
    queue.approve("trace-1", reviewer="alice")

    with pytest.raises(CandidateError, match="unknown candidate"):
        queue.reject("missing", reviewer="bob")
    with pytest.raises(CandidateError, match="already approved"):
        queue.approve("trace-1", reviewer="bob")
    with pytest.raises(CandidateError, match="reviewer is required"):
        queue.reject("trace-1", reviewer=" ")
    with pytest.raises(CandidateError, match="already promoted"):
        queue.promote(case(), trace_id="trace-1")
