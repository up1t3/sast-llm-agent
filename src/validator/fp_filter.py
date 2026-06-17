"""False Positive Filter — heuristic-based filtering to reduce FP rate."""

import logging
import re
from typing import Optional

logger = logging.getLogger(__name__)


# ──────────────────────────────────────────────
# Safe Patterns Registry (per language)
# ──────────────────────────────────────────────

class FalsePositiveFilter:
    """Apply heuristic rules to filter out false positive findings.

    This module detects patterns that indicate the code is actually safe,
    such as parameterized queries, HTML escaping, or proper sanitization.
    """

    # Python-specific safe patterns
    PYTHON_SAFE_PATTERNS = [
        # Parameterized SQL (safe)
        re.compile(r"\.(execute|executemany)\(.*,\s*(?:\[|\()"),          # cursor.execute(query, params)
        re.compile(r"sqlalchemy\.(text|column)\("),                       # SQLAlchemy safe constructs
        re.compile(r"psycopg2\.extras\.execute\_batch"),                  # psycopg2 batch (safe)

        # HTML escaping (safe against XSS)
        re.compile(r"html\.escape\("),                                    # html.escape()
        re.compile(r"markupsafe\.Markup\("),                              # MarkupSafe
        re.compile(r"bleach\.clean\("),                                   # bleach library
        re.compile(r"django\.utils\.html\.conditional_escape"),           # Django escape

        # Path validation (safe against traversal)
        re.compile(r"pathlib\.Path\.resolve\(\)\.is_relative_to\("),      # pathlib safe check
        re.compile(r"os\.path\.abspath\(.*\).startswith\("),             # abspath + prefix check
        re.compile(r"normpath\(.*\).*replace\(.*'\.\.'"),                # normpath cleanup

        # Subprocess with list args (safe against injection)
        re.compile(r"subprocess\.(run|call|Popen)\(.*\[.*\]"),           # subprocess.run([...])
    ]

    # JavaScript/TypeScript safe patterns
    JAVASCRIPT_SAFE_PATTERNS = [
        # Parameterized queries (safe)
        re.compile(r"pg\.pool\.query\(.*,.*\$1"),                         # pg parameterized
        re.compile(r"mysql2\/promise.*query\(.*,.*\["),                   # mysql2 params

        # HTML escaping (safe against XSS)
        re.compile(r"DOMPurify\.sanitize\("),                             # DOMPurify
        re.compile(r"he\.encode\("),                                      # he library
        re.compile(r"\.textContent\s*="),                                 # textContent (safe)
        re.compile(r"React\.createElement.*key"),                         # React with key

        # Path validation
        re.compile(r"path\.resolve\(.*\).*startsWith\("),                # path.resolve + check
    ]

    def __init__(self):
        self._patterns = {
            "python": self.PYTHON_SAFE_PATTERNS,
            "javascript": self.JAVASCRIPT_SAFE_PATTERNS,
            "typescript": self.JAVASCRIPT_SAFE_PATTERNS,
        }

    def is_safe(self, code: str, language: str, cwe_id: str) -> bool:
        """Check if the given code chunk contains safe patterns for this CWE.

        Args:
            code: Source code snippet.
            language: Programming language identifier.
            cwe_id: CWE identifier of the finding (e.g., "CWE-89").

        Returns:
            ``True`` if the code appears to be safe (FP likely), ``False`` otherwise.
        """
        patterns = self._patterns.get(language.lower(), [])

        # SQL Injection (CWE-89) — check for parameterized queries
        if cwe_id == "CWE-89":
            for pattern in patterns:
                if pattern.search(code):
                    logger.debug(f"FP filtered: {cwe_id} → safe pattern detected")
                    return True

        # XSS (CWE-79) — check for escaping/sanitization
        elif cwe_id == "CWE-79":
            for pattern in patterns:
                if pattern.search(code):
                    logger.debug(f"FP filtered: {cwe_id} → safe pattern detected")
                    return True

        # Command Injection (CWE-78) — check for list-based subprocess calls
        elif cwe_id == "CWE-78":
            if language == "python":
                if re.search(r"subprocess\.(run|call)\(.*\[", code):
                    return True

        # Path Traversal (CWE-22) — check for path validation
        elif cwe_id == "CWE-22":
            for pattern in patterns:
                if pattern.search(code):
                    return True

        return False

    def filter_findings(
        self, findings: list[dict], source_code_map: dict[str, str]
    ) -> list[dict]:
        """Filter a batch of findings, removing likely false positives.

        Args:
            findings: List of vulnerability dicts from LLM (with ``file_path``, ``cwe_id``).
            source_code_map: Mapping of file paths → full source code for context checks.

        Returns:
            Filtered list with FP candidates removed or downgraded.
        """
        cleaned: list[dict] = []
        fp_count = 0

        for finding in findings:
            file_path = finding.get("file_path", "")
            cwe_id = finding.get("cwe_id", "")
            language = self._detect_language(file_path)

            # Get surrounding code context (if available)
            source_code = source_code_map.get(file_path, "")

            if self.is_safe(source_code, language, cwe_id):
                fp_count += 1
                logger.info(f"FP removed: {cwe_id} in {file_path}")
                continue

            # Downgrade confidence for uncertain findings
            if finding.get("confidence", 0) < 0.7:
                finding["confidence"] *= 0.8  # penalty
                finding["review_needed"] = True

            cleaned.append(finding)

        logger.info(f"FP filter: removed {fp_count}/{len(findings)} findings ({100 * fp_count / max(len(findings), 1):.1f}%)")
        return cleaned

    @staticmethod
    def _detect_language(file_path: str) -> str:
        """Detect language from file extension."""
        ext = file_path.rsplit(".", 1)[-1].lower() if "." in file_path else ""
        mapping = {
            "py": "python",
            "js": "javascript",
            "jsx": "javascript",
            "ts": "typescript",
            "tsx": "typescript",
            "java": "java",
        }
        return mapping.get(ext, "unknown")