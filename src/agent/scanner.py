"""SAST Scanner — orchestrates code parsing, LLM analysis, validation, and reporting."""

import asyncio
import logging
from pathlib import Path
from typing import Optional

from src.llm_client.client import LLMClient, SASTResult, Vulnerability
from src.parser.chunker import CodeChunker, Chunk
from src.validator.fp_filter import FalsePositiveFilter
from src.validator.severity import SeverityCalculator
from src.validator.cwe_mapper import CweOwaspMapper
from src.cache.result_cache import ResultCache
from src.indexer.cross_file_index import CrossFileIndex

logger = logging.getLogger(__name__)


class SASTScanner:
    """Orchestrates the full SAST pipeline: parse → scan → validate → report.

    Pipeline stages:
        1. Parse source files into chunks (CodeChunker)
        2. Check cache → skip if result exists (ResultCache)
        3. Send new chunks to LLM for vulnerability analysis (LLMClient)
        4. Cache results (ResultCache)
        5. Filter false positives (FalsePositiveFilter)
        6. Map CWE→OWASP and calculate severity (CweOwaspMapper, SeverityCalculator)

    Usage:
        scanner = SASTScanner(api_url="http://localhost:1234/v1")
        results = scanner.scan_directory("./my-project/src")
    """

    def __init__(
        self,
        api_url: str = "http://localhost:1234/v1",
        max_chunk_size: int = 3500,
        confidence_threshold: float = 0.7,
        concurrency: int = 6,
        cwe_config_path: Optional[Path] = None,
        cache_enabled: bool = True,
    ):
        self.llm_client = LLMClient(api_url=api_url)
        self.chunker = CodeChunker(max_chunk_size=max_chunk_size)
        self.fp_filter = FalsePositiveFilter()
        self.indexer = CrossFileIndex()
        self.cwe_mapper = CweOwaspMapper(config_path=cwe_config_path)
        self.severity_calc = SeverityCalculator()
        self.cache = ResultCache() if cache_enabled else None

        self.confidence_threshold = confidence_threshold
        self.concurrency = concurrency
        self._processed_hashes: set[str] = set()
        self._source_code_map: dict[str, str] = {}  # file_path → full source

    # ──────────────────────────────────────────────
    # Public API
    # ──────────────────────────────────────────────

    def scan_directory(self, directory: Path, progress_callback=None) -> list[Vulnerability]:
        """Scan an entire directory tree for vulnerabilities.

        Pipeline stages:
            1. Parse → chunks (CodeChunker)
            2. Scan → LLM analysis (LLMClient)
            3. Filter → remove false positives (FalsePositiveFilter)
            4. Enrich → CWE→OWASP mapping + severity calc (CweOwaspMapper, SeverityCalculator)

        Args:
            directory: Root path to analyze.

        Returns:
            List of validated ``Vulnerability`` findings sorted by risk score.
        """
        logger.info(f"Starting scan on {directory}")
        self.indexer.index_directory(directory)
        chunks = self.chunker.scan_directory(directory)
        if not chunks:
            logger.warning("No parseable files found.")
            return []

        # Build source code map for FP filtering context
        self._build_source_map(directory)

        # Deduplicate by hash
        unique_chunks = [c for c in chunks if self._is_new(c.chunk_hash)]
        logger.info(f"Processing {len(unique_chunks)} unique chunks (skipped {len(chunks) - len(unique_chunks)} duplicates)")

        raw_findings: list[dict] = []
        loop = asyncio.new_event_loop()

        async def _scan():
            tasks = [self._analyze_chunk(chunk) for chunk in unique_chunks]
            semaphore = asyncio.Semaphore(self.concurrency)
            bounded_tasks = [_bounded(task, semaphore) for task in tasks]
            results = await asyncio.gather(*bounded_tasks, return_exceptions=True)

            all_findings: list[dict] = []
            processed_count = 0
            findings_count = 0
            for result in results:
                if isinstance(result, Exception):
                    logger.error(f"Chunk scan failed: {result}")
                    processed_count += 1
                    continue
                if isinstance(result, SASTResult):
                    for vuln in result.vulnerabilities:
                        finding = vuln.model_dump()
                        all_findings.append(finding)
                    findings_count += len(result.vulnerabilities)
                processed_count += 1
                
                if progress_callback and processed_count % 5 == 0:
                    progress_callback(
                        total=len(unique_chunks),
                        processed=processed_count,
                        findings=findings_count,
                        log=f"LLM analyzing: {processed_count}/{len(unique_chunks)} chunks done, {findings_count} findings so far"
                    )
            
            if progress_callback:
                progress_callback(
                    total=len(unique_chunks),
                    processed=processed_count,
                    findings=findings_count,
                    log=f"LLM analysis complete: {findings_count} raw findings"
                )

            return all_findings

        def _bounded(coro, sem):
            async def wrapper():
                async with sem:
                    return await coro
            return wrapper()

        raw_findings = loop.run_until_complete(_scan())
        logger.info(f"LLM analysis complete. Raw findings: {len(raw_findings)}")

        # ── Stage 3: FP Filter ────────────────────────
        cleaned = self.fp_filter.filter_findings(raw_findings, self._source_code_map)
        logger.info(f"After FP filter: {len(cleaned)} findings remain")

        # ── Stage 4: CWE→OWASP Enrichment ─────────────
        enriched = self.cwe_mapper.enrich_batch(cleaned)

        # ── Stage 5: Severity Calculation ─────────────
        scored = self.severity_calc.process_batch(enriched)

        # Convert back to Vulnerability models
        vulnerabilities = [Vulnerability.model_validate(v) for v in scored]
        logger.info(f"Scan complete. Final findings: {len(vulnerabilities)}")
        return vulnerabilities

    # ──────────────────────────────────────────────
    # Internal Methods
    # ──────────────────────────────────────────────

    def _build_source_map(self, directory: Path) -> None:
        """Pre-load source files into memory for FP filtering context.
        
        Only loads files that match supported extensions to save memory.
        """
        glob_pattern = "**/*"
        skip_dirs = {"node_modules", ".git", "__pycache__", "venv", ".venv", "dist", "build"}
        supported_exts = {".py", ".js", ".jsx", ".ts", ".tsx", ".java"}

        for file_path in directory.glob(glob_pattern):
            if not file_path.is_file():
                continue
            if any(part in skip_dirs for part in file_path.parts):
                continue
            if file_path.suffix.lower() not in supported_exts:
                continue

            try:
                source = file_path.read_text(encoding="utf-8")
                self._source_code_map[str(file_path)] = source
            except (UnicodeDecodeError, OSError):
                pass

    async def _analyze_chunk(self, chunk: Chunk) -> SASTResult:
        """Send a single chunk to the LLM for analysis (with cache support)."""
        # Check cache first
        if self.cache:
            cached = self.cache.get(chunk.chunk_hash)
            if cached:
                logger.debug(f"Cache hit for {chunk.chunk_hash}, skipping LLM call")
                result = SASTResult.model_validate(cached)
                for vuln in result.vulnerabilities:
                    vuln.file_path = chunk.file_path
                return result

        # Attempt to get context from the index if the chunk belongs to a function/class
        context = None
        if chunk.function_name:
            context = self.indexer.get_context_for_definition(chunk.function_name)

        try:
            result = self.llm_client.scan_chunk(chunk.code, chunk.language, context=context)
            # Inject file_path into each vulnerability for downstream processing
            for vuln in result.vulnerabilities:
                vuln.file_path = chunk.file_path

            # Store in cache
            if self.cache:
                self.cache.set(chunk.chunk_hash, chunk.file_path, result.model_dump())

            return result
        except RuntimeError as exc:
            logger.error(f"Failed to analyze chunk {chunk.chunk_hash}: {exc}")
            raise

    def _is_new(self, chunk_hash: str) -> bool:
        """Check if this chunk hash has not been processed yet."""
        if chunk_hash in self._processed_hashes:
            return False
        self._processed_hashes.add(chunk_hash)
        return True