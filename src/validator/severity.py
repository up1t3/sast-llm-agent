"""Severity Calculator — computes final risk score based on confidence and base severity."""

import logging
from typing import Optional

logger = logging.getLogger(__name__)


# ──────────────────────────────────────────────
# Severity Weights (CVSS-like baseline)
# ──────────────────────────────────────────────

SEVERITY_WEIGHTS: dict[str, float] = {
    "CRITICAL": 9.5,
    "HIGH": 8.0,
    "MEDIUM": 6.0,
    "LOW": 4.0,
}


class SeverityCalculator:
    """Calculate final severity score for vulnerability findings.

    Formula: ``Final = Base_Weight × Confidence``

    This ensures that low-confidence findings are downgraded even if the
    base severity is high, reducing false alarm fatigue.
    """

    def __init__(self):
        self._weights = SEVERITY_WEIGHTS.copy()

    def calculate(self, severity: str, confidence: float) -> float:
        """Compute final risk score for a finding.

        Args:
            severity: Raw severity label (CRITICAL / HIGH / MEDIUM / LOW).
            confidence: Confidence score from LLM (0.0–1.0).

        Returns:
            Final risk score (0.0–10.0). Higher = more dangerous.
        """
        base_weight = self._weights.get(severity.upper(), 5.0)
        final_score = round(base_weight * confidence, 2)
        return min(final_score, 10.0)

    def classify(self, score: float) -> str:
        """Convert a numeric risk score back to a severity label.

        Args:
            score: Numeric risk score (0.0–10.0).

        Returns:
            Severity label string.
        """
        if score >= 9.0:
            return "CRITICAL"
        elif score >= 7.0:
            return "HIGH"
        elif score >= 4.0:
            return "MEDIUM"
        else:
            return "LOW"

    def process_finding(self, finding: dict) -> dict:
        """Apply severity calculation to a single finding in-place.

        Args:
            finding: Vulnerability dict with ``severity`` and ``confidence`` keys.

        Returns:
            Modified finding with added ``risk_score`` and adjusted ``final_severity``.
        """
        raw_severity = finding.get("severity", "MEDIUM").upper()
        confidence = float(finding.get("confidence", 0.5))

        risk_score = self.calculate(raw_severity, confidence)
        final_severity = self.classify(risk_score)

        # Log downgrades for transparency
        if final_severity != raw_severity:
            logger.info(
                f"Severity adjusted: {raw_severity} → {final_severity} "
                f"(score={risk_score}, confidence={confidence})"
            )

        finding["risk_score"] = risk_score
        finding["final_severity"] = final_severity
        return finding

    def process_batch(self, findings: list[dict]) -> list[dict]:
        """Apply severity calculation to a batch of findings.

        Args:
            findings: List of vulnerability dicts.

        Returns:
            Sorted list by risk_score (descending).
        """
        processed = [self.process_finding(f) for f in findings]
        return sorted(processed, key=lambda x: x["risk_score"], reverse=True)