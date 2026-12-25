"""Pure-stdlib T >= 1.0 temperature calibrator and adaptive quantile ECE.

PROTOTYPE / LAB — strictly enforces non-sharpening temperature scaling
(`T >= 1.0`, searching `[1.0, 6.0]` by default) with explicit train/val/test
separation: call `fit(val_probs, val_labels)` on validation data, then
`evaluate(test_probs, test_labels)` on held-out evaluation data without refitting.
"""

from __future__ import annotations

import math
from collections.abc import Sequence
from dataclasses import asdict, dataclass
from typing import Any

MIN_CALIBRATION_TEMPERATURE = 1.0
MAX_CALIBRATION_TEMPERATURE = 6.0
DEFAULT_TEMPERATURE_STEP = 0.05
DEFAULT_ECE_BINS = 10
_DEFAULT_EPS = 1e-6


def _require_strict_int(value: Any, name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise TypeError(f"{name} must be a strict int (bool rejected)")
    return value


def _require_finite_float(value: Any, name: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise TypeError(f"{name} must be a finite number (bool rejected)")
    num = float(value)
    if not math.isfinite(num):
        raise ValueError(f"{name} must be finite, got {value!r}")
    return num


def _validate_probs(probs: Sequence[float], *, name: str = "probs") -> list[float]:
    if not isinstance(probs, Sequence) or isinstance(probs, (str, bytes, bytearray)):
        raise TypeError(f"{name} must be a sequence of probabilities in [0.0, 1.0]")
    validated: list[float] = []
    for idx, raw in enumerate(probs):
        p = _require_finite_float(raw, f"{name}[{idx}]")
        if not 0.0 <= p <= 1.0:
            raise ValueError(f"{name}[{idx}] must be in [0.0, 1.0], got {p!r}")
        validated.append(p)
    if not validated:
        raise ValueError(f"{name} must not be empty")
    return validated


def _validate_labels(labels: Sequence[int], *, name: str = "labels") -> list[int]:
    if not isinstance(labels, Sequence) or isinstance(labels, (str, bytes, bytearray)):
        raise TypeError(f"{name} must be a sequence of strict int labels in {{0, 1}}")
    validated: list[int] = []
    for idx, raw in enumerate(labels):
        y = _require_strict_int(raw, f"{name}[{idx}]")
        if y not in (0, 1):
            raise ValueError(f"{name}[{idx}] must be 0 or 1, got {y!r}")
        validated.append(y)
    if not validated:
        raise ValueError(f"{name} must not be empty")
    return validated


def _validate_probs_and_labels(
    probs: Sequence[float],
    labels: Sequence[int],
) -> tuple[list[float], list[int]]:
    p_list = _validate_probs(probs)
    y_list = _validate_labels(labels)
    if len(p_list) != len(y_list):
        raise ValueError(
            f"probs and labels must have equal length, got {len(p_list)} vs "
            f"{len(y_list)}"
        )
    return p_list, y_list


def _require_non_sharpening_temperature(temperature: Any) -> float:
    temp = _require_finite_float(temperature, "temperature")
    if temp < MIN_CALIBRATION_TEMPERATURE:
        raise ValueError(
            f"temperature must be >= {MIN_CALIBRATION_TEMPERATURE:.1f} "
            f"(sharpening below 1.0 is disallowed), got {temp!r}"
        )
    return temp


def _scale_single_prob(prob: float, temperature: float, eps: float = _DEFAULT_EPS) -> float:
    clamped = min(1.0 - eps, max(eps, prob))
    logit = math.log(clamped / (1.0 - clamped))
    scaled_logit = logit / temperature
    if scaled_logit >= 0.0:
        z = math.exp(-scaled_logit)
        return 1.0 / (1.0 + z)
    z = math.exp(scaled_logit)
    return z / (1.0 + z)


def scale_probabilities(
    probs: Sequence[float],
    temperature: float,
    *,
    eps: float = _DEFAULT_EPS,
) -> list[float]:
    """Apply numerically stable binary logit scaling with T >= 1.0."""
    temp = _require_non_sharpening_temperature(temperature)
    eps_val = _require_finite_float(eps, "eps")
    if not 0.0 < eps_val < 0.5:
        raise ValueError(f"eps must be in (0.0, 0.5), got {eps_val!r}")
    p_list = _validate_probs(probs)
    return [_scale_single_prob(p, temp, eps=eps_val) for p in p_list]


def binary_nll(
    probs: Sequence[float],
    labels: Sequence[int],
    *,
    eps: float = _DEFAULT_EPS,
) -> float:
    """Compute mean binary negative log-likelihood (log loss)."""
    eps_val = _require_finite_float(eps, "eps")
    if not 0.0 < eps_val < 0.5:
        raise ValueError(f"eps must be in (0.0, 0.5), got {eps_val!r}")
    p_list, y_list = _validate_probs_and_labels(probs, labels)
    total = 0.0
    for p, y in zip(p_list, y_list, strict=True):
        clamped = min(1.0 - eps_val, max(eps_val, p))
        if y == 1:
            total -= math.log(clamped)
        else:
            total -= math.log(1.0 - clamped)
    return total / len(p_list)


def adaptive_quantile_ece(
    probs: Sequence[float],
    labels: Sequence[int],
    *,
    n_bins: int = DEFAULT_ECE_BINS,
) -> float:
    """Compute permutation-invariant equal-mass adaptive quantile ECE.

    Samples are grouped by exact probability value first so tied probabilities
    share their group's mean label before slicing across quantile bins.
    """
    bins = _require_strict_int(n_bins, "n_bins")
    if bins < 1:
        raise ValueError(f"n_bins must be >= 1, got {bins}")
    p_list, y_list = _validate_probs_and_labels(probs, labels)
    total_n = len(p_list)

    # Collapse identical probability values to mean label for tie invariance.
    grouped: dict[float, list[int]] = {}
    for p, y in zip(p_list, y_list, strict=True):
        grouped.setdefault(p, []).append(y)

    expanded: list[tuple[float, float]] = []
    for p in sorted(grouped):
        ys = grouped[p]
        mean_y = sum(ys) / len(ys)
        expanded.extend((p, mean_y) for _ in ys)

    effective_bins = min(bins, total_n)
    ece = 0.0
    for bin_idx in range(effective_bins):
        start = (bin_idx * total_n) // effective_bins
        end = ((bin_idx + 1) * total_n) // effective_bins
        bucket = expanded[start:end]
        if not bucket:
            continue
        mean_conf = sum(item[0] for item in bucket) / len(bucket)
        mean_acc = sum(item[1] for item in bucket) / len(bucket)
        ece += (len(bucket) / total_n) * abs(mean_acc - mean_conf)
    return round(ece, 6)


@dataclass(frozen=True)
class CalibrationSummary:
    """Held-out evaluation summary for TemperatureCalibrator."""

    temperature: float
    nll_before: float
    nll_after: float
    ece_before: float
    ece_after: float
    accuracy: float
    false_positive_rate: float
    false_negative_rate: float
    n_samples: int
    decision_threshold: float = 0.50
    n_bins: int = DEFAULT_ECE_BINS
    gold_rows_printed: bool = False

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class TemperatureCalibrator:
    """Non-sharpening (T >= 1.0) binary temperature calibrator with split isolation."""

    def __init__(
        self,
        *,
        min_temperature: float = MIN_CALIBRATION_TEMPERATURE,
        max_temperature: float = MAX_CALIBRATION_TEMPERATURE,
        step: float = DEFAULT_TEMPERATURE_STEP,
        n_bins: int = DEFAULT_ECE_BINS,
    ) -> None:
        min_t = _require_non_sharpening_temperature(min_temperature)
        max_t = _require_finite_float(max_temperature, "max_temperature")
        if max_t < min_t:
            raise ValueError(
                f"max_temperature ({max_t}) must be >= min_temperature ({min_t})"
            )
        step_val = _require_finite_float(step, "step")
        if step_val <= 0.0:
            raise ValueError(f"step must be > 0.0, got {step_val!r}")
        bins = _require_strict_int(n_bins, "n_bins")
        if bins < 1:
            raise ValueError(f"n_bins must be >= 1, got {bins}")

        self.min_temperature = min_t
        self.max_temperature = max_t
        self.step = step_val
        self.n_bins = bins
        self.temperature_: float | None = None
        self.fitted_: bool = False
        self.val_nll_before_: float | None = None
        self.val_nll_after_: float | None = None

    def _candidate_grid(self) -> list[float]:
        candidates: list[float] = []
        idx = 0
        while True:
            cand = round(self.min_temperature + idx * self.step, 10)
            if cand >= self.max_temperature:
                break
            candidates.append(max(MIN_CALIBRATION_TEMPERATURE, cand))
            idx += 1
        max_clamped = max(MIN_CALIBRATION_TEMPERATURE, self.max_temperature)
        if not candidates or candidates[-1] < max_clamped:
            candidates.append(max_clamped)
        return candidates

    def fit(self, val_probs: Sequence[float], val_labels: Sequence[int]) -> float:
        """Fit T in [min_temperature, max_temperature] (>= 1.0) on validation data."""
        p_val, y_val = _validate_probs_and_labels(val_probs, val_labels)
        nll_before = binary_nll(p_val, y_val)

        best_t = self.min_temperature
        best_nll = float("inf")
        for cand_t in self._candidate_grid():
            scaled = [_scale_single_prob(p, cand_t) for p in p_val]
            nll = binary_nll(scaled, y_val)
            if nll < best_nll - 1e-12:
                best_nll = nll
                best_t = cand_t

        best_t = max(MIN_CALIBRATION_TEMPERATURE, float(best_t))
        self.temperature_ = best_t
        self.fitted_ = True
        self.val_nll_before_ = round(nll_before, 6)
        self.val_nll_after_ = round(best_nll, 6)
        return best_t

    def _require_fitted_temperature(self) -> float:
        if not self.fitted_ or self.temperature_ is None:
            raise RuntimeError(
                "TemperatureCalibrator must be fitted with fit() before use"
            )
        return max(MIN_CALIBRATION_TEMPERATURE, self.temperature_)

    def transform(self, probs: Sequence[float]) -> list[float]:
        """Scale probabilities using the fitted T >= 1.0 without refitting."""
        temp = self._require_fitted_temperature()
        return scale_probabilities(probs, temp)

    def evaluate(
        self,
        test_probs: Sequence[float],
        test_labels: Sequence[int],
        *,
        decision_threshold: float = 0.50,
    ) -> CalibrationSummary:
        """Evaluate the fitted T on held-out test data without refitting."""
        temp = self._require_fitted_temperature()
        thr = _require_finite_float(decision_threshold, "decision_threshold")
        if not 0.0 < thr < 1.0:
            raise ValueError(
                f"decision_threshold must be in (0.0, 1.0), got {thr!r}"
            )
        p_test, y_test = _validate_probs_and_labels(test_probs, test_labels)
        scaled = [_scale_single_prob(p, temp) for p in p_test]

        nll_before = binary_nll(p_test, y_test)
        nll_after = binary_nll(scaled, y_test)
        ece_before = adaptive_quantile_ece(p_test, y_test, n_bins=self.n_bins)
        ece_after = adaptive_quantile_ece(scaled, y_test, n_bins=self.n_bins)

        tp = fp = tn = fn = 0
        for p_cal, y in zip(scaled, y_test, strict=True):
            pred = 1 if p_cal >= thr else 0
            if pred == 1 and y == 1:
                tp += 1
            elif pred == 1 and y == 0:
                fp += 1
            elif pred == 0 and y == 0:
                tn += 1
            else:
                fn += 1

        n_samples = len(y_test)
        accuracy = (tp + tn) / n_samples
        fpr = fp / (fp + tn) if (fp + tn) > 0 else 0.0
        fnr = fn / (fn + tp) if (fn + tp) > 0 else 0.0

        return CalibrationSummary(
            temperature=round(temp, 6),
            nll_before=round(nll_before, 6),
            nll_after=round(nll_after, 6),
            ece_before=round(ece_before, 6),
            ece_after=round(ece_after, 6),
            accuracy=round(accuracy, 6),
            false_positive_rate=round(fpr, 6),
            false_negative_rate=round(fnr, 6),
            n_samples=n_samples,
            decision_threshold=round(thr, 6),
            n_bins=self.n_bins,
            gold_rows_printed=False,
        )
