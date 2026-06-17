"""LLM Client — OpenAI-compatible wrapper for LM Studio / llama.cpp server."""

import logging
import time
import yaml
import os
from pathlib import Path
from typing import Optional

from openai import OpenAI, APIConnectionError, APITimeoutError
from openai.types.chat import ChatCompletionMessageParam
from pydantic import BaseModel, Field

logger = logging.getLogger(__name__)


# ──────────────────────────────────────────────
# Pydantic Models for SAST Results
# ──────────────────────────────────────────────

class Vulnerability(BaseModel):
    """Single vulnerability finding."""
    cwe_id: str = Field(description="CWE identifier, e.g. CWE-89")
    owasp_category: str = Field(description="OWASP Top 10 category, e.g. A03:2021-Injection")
    severity: str = Field(description="CRITICAL | HIGH | MEDIUM | LOW")
    line_start: int = Field(ge=1, description="Start line number in source file")
    line_end: int = Field(ge=1, description="End line number in source file")
    confidence: float = Field(ge=0.0, le=1.0, description="Confidence score 0.0-1.0")
    remediation: str = Field(description="Recommended fix or mitigation")
    details: Optional[str] = Field(None, description="Additional context about the vulnerability")
    reasoning: str = Field(description="Step-by-step reasoning of how the vulnerability was detected (Chain-of-Thought)")
    file_path: Optional[str] = Field(None, description="Source file path where vulnerability was found")

    model_config = {"extra": "allow"}  # Allow risk_score, final_severity from validator


class ScanMetadata(BaseModel):
    """Metadata about the scan operation."""
    status: str = Field(description="success | failed | partial")
    chunks_scanned: int = Field(default=0)
    error: Optional[str] = None


class SASTResult(BaseModel):
    """Complete SAST analysis result from LLM."""
    vulnerabilities: list[Vulnerability] = Field(default_factory=list)
    scan_metadata: ScanMetadata = Field(default_factory=lambda: ScanMetadata(status="success"))


# ──────────────────────────────────────────────
# System Prompt Template
# ──────────────────────────────────────────────

SYSTEM_PROMPT_TEMPLATE = """\
You are an expert SAST (Static Application Security Testing) auditor. \
Analyze the provided code snippet for vulnerabilities matching OWASP Top 10 (2021) and CWE Top 25.

## Rules:
- Return STRICT JSON matching the provided schema. No explanations outside JSON.
- If no vulnerability is found, return an empty `vulnerabilities` list with status "success".
- Do NOT fabricate line numbers — use only what is visible in the code.
- Confidence < 0.7 means you are uncertain; mark accordingly.
- **Reasoning is mandatory**: For every vulnerability found, you MUST provide a clear, step-by-step Chain-of-Thought reasoning in the `reasoning` field.

## Output Schema:
```json
{{
  "vulnerabilities": [
    {{
      "cwe_id": "CWE-XX",
      "owasp_category": "Axx:2021-Category_Name",
      "severity": "CRITICAL|HIGH|MEDIUM|LOW",
      "line_start": <int>,
      "line_end": <int>,
      "confidence": <float 0.0-1.0>,
      "remediation": "<string>",
      "details": "<optional string>",
      "reasoning": "<Your step-by-step analysis of why this is a vulnerability>"
    }}
  ],
  "scan_metadata": {{
    "status": "success",
    "chunks_scanned": 1,
    "error": null
  }}
}}
```

## Target Vulnerability Types:
- SQL Injection (CWE-89)
- Cross-Site Scripting / XSS (CWE-79)
- Path Traversal (CWE-22)
- Deserialization of Untrusted Data (CWE-502)
- Hardcoded Secrets (CWE-798, CWE-321)
- Command Injection (CWE-78)
- SSRF (CWE-918)
- Insecure Direct Object References (CWE-639)
- Broken Access Control (CWE-284)
- XML External Entity / XXE (CWE-611)
"""


# ──────────────────────────────────────────────
# LLM Client
# ──────────────────────────────────────────────

class LLMClient:
    """Client for LM Studio / llama.cpp OpenAI-compatible API."""

    def __init__(
        self,
        api_url: Optional[str] = None,
        api_key: str = "lm-studio",
        max_retries: int = 3,
        timeout: float = 300.0,
        temperature: float = 0.1,
        max_tokens: int = 8192,
        prompts_path: Optional[Path] = None,
        system_prompt_key: str = "sast_auditor",
    ):
        # Debugging: print environment variables to see what's passed to the container
        env_url = os.getenv("OPENAI_BASE_URL")
        env_llm_url = os.getenv("LLM_API_URL")
        logger.info(f"DEBUG: Environment OPENAI_BASE_URL={env_url}")
        logger.info(f"DEBUG: Environment LLM_API_URL={env_llm_url}")

        self.api_url = (
            api_url 
            or env_url
            or env_llm_url
            or "http://localhost:1234/v1"
        )
        self.client = OpenAI(base_url=self.api_url, api_key=api_key)
        logger.info(f"LLM Client initialized with base_url: {self.api_url}")
        self.max_retries = max_retries
        self.timeout = timeout
        self.temperature = temperature
        self.max_tokens = max_tokens
        self.prompts_path = prompts_path or Path(__file__).parent.parent.parent / "src" / "prompts" / "system_prompts.yaml"
        self.system_prompt_key = system_prompt_key
        self._system_prompt, self._examples = self._load_prompts()

    def _load_prompts(self) -> tuple[str, list[dict]]:
        system_prompt = SYSTEM_PROMPT_TEMPLATE
        examples = []
        try:
            with open(self.prompts_path, 'r', encoding='utf-8') as f:
                prompts_data = yaml.safe_load(f)
            
            config = prompts_data.get(self.system_prompt_key, {})
            system_prompt = config.get('system', SYSTEM_PROMPT_TEMPLATE)
            
            examples_data = config.get('examples', [])
            for ex in examples_data:
                examples.append({
                    "user": ex.get('input', ''),
                    "assistant": ex.get('output', '')
                })
        except Exception as e:
            logger.error(f"Failed to load prompts from {self.prompts_path}: {e}")
            
        return system_prompt, examples

    def scan_chunk(self, code: str, language: str, context: Optional[str] = None) -> SASTResult:
        """Send a single code chunk to the LLM for vulnerability analysis.

        Args:
            code: Source code snippet to analyze.
            language: Programming language identifier (python, javascript, java, etc.).
            context: Optional source code context (e.g., related definitions) to improve analysis.

        Returns:
            Validated ``SASTResult`` with findings or an empty list if safe.

        Raises:
            RuntimeError: If all retries are exhausted.
        """
        user_prompt = f"Language: {language}\n\n"
        if context:
            user_prompt += f"## Context (related definitions):\n```\n{context}\n```\n\n"
        user_prompt += f"Code:\n```{language.lower()}\n{code}\n```"

        last_error = None
        for attempt in range(1, self.max_retries + 1):
            try:
                logger.debug(f"Attempt {attempt}/{self.max_retries} — scanning chunk ({len(code)} chars) via {self.api_url}")

                messages: list[ChatCompletionMessageParam] = [
                    {"role": "system", "content": self._system_prompt},
                ]
                for ex in self._examples:
                    messages.append({"role": "user", "content": ex["user"]})
                    messages.append({"role": "assistant", "content": ex["assistant"]})
                messages.append({"role": "user", "content": user_prompt})

                try:
                    response = self.client.chat.completions.create(
                        model="local-model",
                        messages=messages,
                        temperature=self.temperature,
                        max_tokens=self.max_tokens,
                        response_format={"type": "json_object"},
                        timeout=self.timeout,
                    )
                except Exception:
                    # Fallback: some LLM servers (LM Studio) don't support json_object
                    response = self.client.chat.completions.create(
                        model="local-model",
                        messages=messages,
                        temperature=self.temperature,
                        max_tokens=self.max_tokens,
                        timeout=self.timeout,
                    )

                content = response.choices[0].message.content
                if content is None:
                    raise ValueError("LLM returned an empty response (content is None).")
                raw_json = content.strip()
                
                # Strip markdown code blocks if present (LLM wraps JSON in ```json ... ```)
                if raw_json.startswith("```"):
                    lines = raw_json.split("\n")
                    # Remove first line (```json) and last line (```)
                    lines = [l for l in lines if not l.strip().startswith("```")]
                    raw_json = "\n".join(lines).strip()
                
                return SASTResult.model_validate_json(raw_json)

            except (APIConnectionError, APITimeoutError) as exc:
                last_error = exc
                logger.warning(f"Attempt {attempt} failed (connection/timeout) to {self.api_url}: {exc}")
                time.sleep(2 ** attempt)  # exponential backoff

            except Exception as exc:
                last_error = exc
                logger.error(f"Attempt {attempt} failed: {exc}")
                return SASTResult(
                    vulnerabilities=[],
                    scan_metadata=ScanMetadata(status="failed", error=str(exc)),
                )

        raise RuntimeError(f"All {self.max_retries} retries exhausted. Last error: {last_error}")