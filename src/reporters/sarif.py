"""SARIF Reporter — converts vulnerability findings to SARIF 2.1.0 format."""

import json
import logging
from pathlib import Path

import sarif_om
from sarif_om import (
    SarifLog,
    Run,
    Tool,
    ToolComponent,
    ReportingDescriptor,
    Result,
    Message,
    Location,
    PhysicalLocation,
    ArtifactLocation,
)

Driver = ToolComponent

logger = logging.getLogger(__name__)


# ──────────────────────────────────────────────
# Severity Mapping
# ──────────────────────────────────────────────

SEVERITY_MAP: dict[str, str] = {
    "CRITICAL": "error",
    "HIGH": "warning",
    "MEDIUM": "warning",
    "LOW": "note",
}


class SarifReporter:
    """Generate SARIF 2.1.0 reports from vulnerability findings."""

    TOOL_NAME = "sast-llm-agent"
    TOOL_VERSION = "0.1.0"

    def __init__(self, output_path: Path):
        self.output_path = output_path

    def generate(self, vulnerabilities: list) -> str:
        """Convert vulnerability findings to SARIF and write to disk.

        Args:
            vulnerabilities: List of ``Vulnerability`` objects from the scanner.

        Returns:
            Absolute path to the generated SARIF file.
        """
        # Build tool metadata
        tool = Tool(
            driver=Driver(
                name=self.TOOL_NAME,
                version=self.TOOL_VERSION,
                information_uri="https://github.com/sast-llm-agent",
                rules=[self._build_rule(v) for v in vulnerabilities],
            )
        )

        # Build results
        results = [self._build_result(v, idx) for idx, v in enumerate(vulnerabilities)]

        # Assemble SARIF log
        run = Run(tool=tool, results=results)
        sarif_log = SarifLog(version="2.1.0", runs=[run])

        # Serialize and write
        sarif_dict = sarif_log.dict(by_alias=True, exclude_none=True)
        self.output_path.parent.mkdir(parents=True, exist_ok=True)

        with open(self.output_path, "w", encoding="utf-8") as f:
            json.dump(sarif_dict, f, indent=2, ensure_ascii=False)

        logger.info(f"SARIF report written to {self.output_path} ({len(vulnerabilities)} findings)")
        return str(self.output_path.absolute())

    # ──────────────────────────────────────────────
    # Internal Builders
    # ──────────────────────────────────────────────

    @staticmethod
    def _build_rule(vulnerability) -> ReportingDescriptor:
        """Create a SARIF rule descriptor for this vulnerability type."""
        return ReportingDescriptor(
            id=vulnerability.cwe_id,
            name=f"{vulnerability.cwe_id} — {vulnerability.owasp_category}",
            short_description=Message(text=vulnerability.cwe_id),
            full_description=Message(
                text=(
                    f"Potential vulnerability: {vulnerability.owasp_category}. "
                    f"Remediation: {vulnerability.remediation}"
                )
            ),
            default_configuration={
                "level": SEVERITY_MAP.get(vulnerability.severity, "warning")
            },
        )

    @staticmethod
    def _build_result(vulnerability, index: int) -> Result:
        """Create a SARIF result for this finding."""
        return Result(
            rule_id=vulnerability.cwe_id,
            level=SEVERITY_MAP.get(vulnerability.severity, "warning"),
            message=Message(
                text=(
                    f"[{vulnerability.severity}] {vulnerability.owasp_category} "
                    f"detected (confidence: {vulnerability.confidence:.2f}). "
                    f"{vulnerability.remediation}"
                )
            ),
            locations=[
                Location(
                    physical_location=PhysicalLocation(
                        artifact_location=ArtifactLocation(
                            uri=vulnerability.file_path if hasattr(vulnerability, 'file_path') else "unknown",
                        ),
                        region={
                            "start_line": vulnerability.line_start,
                            "end_line": vulnerability.line_end,
                        },
                    )
                )
            ],
        )