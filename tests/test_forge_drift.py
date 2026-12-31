from __future__ import annotations

import pytest

from forge_drift import (
    DriftDetector,
    DriftError,
    TraceSample,
    embedding_distance,
    ks,
    psi,
)


def test_psi_is_zero_for_identical_samples_and_positive_for_shift() -> None:
    assert psi([1.0, 2.0, 3.0], [1.0, 2.0, 3.0]) == 0.0
    assert psi([10.0, 11.0, 12.0], [1.0, 2.0, 3.0]) > 0.2


def test_ks_is_zero_for_identical_samples_and_detects_shift() -> None:
    assert ks([1.0, 2.0, 3.0], [1.0, 2.0, 3.0]) == 0.0
    assert ks([10.0, 11.0, 12.0], [1.0, 2.0, 3.0]) == 1.0


def test_embedding_distance_is_zero_for_same_direction_and_one_for_orthogonal() -> None:
    assert embedding_distance([[1.0, 0.0]], [[2.0, 0.0]]) == 0.0
    assert embedding_distance([[1.0, 0.0]], [[0.0, 1.0]]) == pytest.approx(1.0)


def test_psi_detector_uses_reference_window_and_alerts_with_affected_traces() -> None:
    alerts = []
    detector = DriftDetector(
        reference_window=2, threshold=0.1, method="psi", alert=alerts.append
    ).fit(
        [
            TraceSample("old", value=10.0),
            TraceSample("r1", value=20.0),
            TraceSample("r2", value=30.0),
        ]
    )

    report = detector.check([TraceSample("t1", value=0.0), TraceSample("t2", value=1.0)])

    assert detector.reference_size == 2
    assert report.drifted
    assert report.reference_size == 2
    assert report.affected_trace_ids == ("t1", "t2")
    assert alerts == [report]


def test_ks_detector_does_not_alert_when_same_distribution() -> None:
    alerts = []
    detector = DriftDetector(threshold=0.2, method="ks", alert=alerts.append).fit(
        [TraceSample("r1", value=1.0), TraceSample("r2", value=2.0)]
    )

    report = detector.check([TraceSample("t1", value=1.0), TraceSample("t2", value=2.0)])

    assert not report.drifted
    assert alerts == []


def test_embedding_detector_alerts_and_names_shifted_traces() -> None:
    alerts = []
    detector = DriftDetector(method="embedding", threshold=0.1, alert=alerts.append).fit(
        [TraceSample("r1", embedding=[1.0, 0.0])]
    )

    report = detector.check([TraceSample("t1", embedding=[0.0, 1.0])])

    assert report.drifted
    assert report.score == pytest.approx(1.0)
    assert report.affected_trace_ids == ("t1",)
    assert alerts == [report]


def test_invalid_configuration_and_samples_are_rejected() -> None:
    with pytest.raises(DriftError, match="unknown drift method"):
        DriftDetector(method="bogus")  # type: ignore[arg-type]
    with pytest.raises(DriftError, match="reference_window"):
        DriftDetector(reference_window=0)
    detector = DriftDetector(method="psi")
    with pytest.raises(DriftError, match="fit a reference"):
        detector.check([TraceSample("t", value=1.0)])
    with pytest.raises(DriftError, match="value on every sample"):
        detector.fit([TraceSample("r", value=None)])
    embedding_detector = DriftDetector(method="embedding").fit([TraceSample("r", embedding=[1.0])])
    with pytest.raises(DriftError, match="same dimension"):
        embedding_detector.check([TraceSample("t", embedding=[1.0, 2.0])])
