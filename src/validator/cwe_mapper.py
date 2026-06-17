"""CWE → OWASP Mapper — maps vulnerability findings to OWASP Top 10 categories."""

import logging
from pathlib import Path
from typing import Optional

import yaml

logger = logging.getLogger(__name__)


class CweOwaspMapper:
    """Map CWE identifiers to OWASP Top 10 (2021) categories.

    Loads mapping rules from ``configs/cwe_owasp_mapping.yaml`` and provides
    fast lookup for vulnerability classification.
    """

    def __init__(self, config_path: Optional[Path] = None):
        self._cwe_to_category: dict[str, str] = {}
        self._cwe_to_severity: dict[str, str] = {}

        if config_path and config_path.exists():
            self.load_config(config_path)
        else:
            # Fallback to default mappings
            self._load_defaults()

    def load_config(self, config_path: Path) -> None:
        """Load CWE→OWASP mapping from YAML configuration.

        Args:
            config_path: Path to ``cwe_owasp_mapping.yaml``.
        """
        with open(config_path, "r", encoding="utf-8") as f:
            data = yaml.safe_load(f)

        for entry in data.get("mappings", []):
            category = entry["owasp_category"]
            severity = entry.get("base_severity", "MEDIUM")

            for cwe_id in entry["cwe_ids"]:
                self._cwe_to_category[cwe_id] = category
                self._cwe_to_severity[cwe_id] = severity

        logger.info(f"Loaded {len(self._cwe_to_category)} CWE→OWASP mappings from {config_path}")

    def _load_defaults(self) -> None:
        """Load hardcoded default mappings if config is unavailable."""
        defaults = {
            # A03: Injection
            "CWE-89": ("A03:2021-Injection", "CRITICAL"),
            "CWE-79": ("A03:2021-Injection", "HIGH"),
            "CWE-502": ("A03:2021-Injection", "CRITICAL"),
            "CWE-94": ("A03:2021-Injection", "CRITICAL"),
            "CWE-78": ("A03:2021-Injection", "CRITICAL"),
            # A01: Broken Access Control
            "CWE-284": ("A01:2021-Broken_Access_Control", "HIGH"),
            "CWE-639": ("A01:2021-Broken_Access_Control", "HIGH"),
            # A02: Cryptographic Failures
            "CWE-327": ("A02:2021-Cryptographic_Failures", "HIGH"),
            "CWE-798": ("A02:2021-Cryptographic_Failures", "MEDIUM"),
            # A05: Security Misconfiguration
            "CWE-16": ("A05:2021-Security_Misconfiguration", "MEDIUM"),
            # A09: Logging Failures
            "CWE-778": ("A09:2021-Logging_Failures", "LOW"),
            # A10: SSRF
            "CWE-918": ("A10:2021-SSRF", "HIGH"),
        }

        for cwe_id, (category, severity) in defaults.items():
            self._cwe_to_category[cwe_id] = category
            self._cwe_to_severity[cwe_id] = severity

    def map_cwe(self, cwe_id: str) -> Optional[tuple[str, str]]:
        """Look up OWASP category and base severity for a CWE identifier.

        Args:
            cwe_id: CWE identifier (e.g., "CWE-89").

        Returns:
            Tuple of ``(owasp_category, base_severity)`` or ``None`` if unmapped.
        """
        category = self._cwe_to_category.get(cwe_id)
        severity = self._cwe_to_severity.get(cwe_id, "MEDIUM")
        return (category, severity) if category else None

    def enrich_finding(self, finding: dict) -> dict:
        """Add OWASP mapping to a finding in-place.

        If the CWE is not mapped, leaves existing values untouched and logs a warning.

        Args:
            finding: Vulnerability dict with ``cwe_id`` key.

        Returns:
            Modified finding with validated ``owasp_category`` and ``severity``.
        """
        cwe_id = finding.get("cwe_id", "")
        mapping = self.map_cwe(cwe_id)

        if mapping:
            category, severity = mapping
            # Only override if LLM didn't provide a value
            if not finding.get("owasp_category"):
                finding["owasp_category"] = category
            if not finding.get("severity"):
                finding["severity"] = severity
        else:
            logger.warning(f"No OWASP mapping for {cwe_id}; using LLM-provided values")

        return finding

    def enrich_batch(self, findings: list[dict]) -> list[dict]:
        """Enrich a batch of findings with CWE→OWASP mappings.

        Args:
            findings: List of vulnerability dicts.

        Returns:
            Enriched list with validated OWASP categories and severity labels.
        """
        return [self.enrich_finding(f) for f in findings]