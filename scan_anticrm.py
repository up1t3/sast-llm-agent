"""
Autonomous SAST Scan — AntiCRM Repository
=========================================
Запустите этот скрипт на своей машине с работающим LM Studio:

    uv run --python .venv/Scripts/python.exe scan_anticrm.py

Требования:
  - LM Studio запущен и отвечает на http://localhost:1234/v1/models
  - Модель загружена (Qwen2.5-Coder-7B-Instruct или аналог)
"""

import sys
import time
import logging
from pathlib import Path

# Add project root to path
sys.path.insert(0, str(Path(__file__).parent))

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    datefmt="%H:%M:%S",
)
logger = logging.getLogger(__name__)


def check_lm_studio(api_url: str = "http://localhost:1234/v1/models") -> bool:
    """Verify that LM Studio server is running and accessible."""
    import urllib.request
    import json

    try:
        req = urllib.request.Request(api_url, method="GET")
        with urllib.request.urlopen(req, timeout=5) as resp:
            data = json.loads(resp.read().decode())
            if data.get("data"):
                model_id = data["data"][0]["id"]
                logger.info(f"LM Studio connected — model: {model_id}")
                return True
    except Exception as exc:
        logger.warning(f"Cannot reach LM Studio at {api_url}: {exc}")

    return False


def run_scan():
    """Execute full SAST pipeline on AntiCRM backend."""
    from openai import OpenAI
    from src.parser.chunker import CodeChunker
    from src.indexer.cross_file_index import CrossFileIndex
    from src.validator.fp_filter import FalsePositiveFilter
    from src.validator.severity import SeverityCalculator
    from src.validator.cwe_mapper import CweOwaspMapper
    from src.cache.result_cache import ResultCache
    from src.reporters.sarif import SarifReporter

    # ── Step 0: Check LM Studio ────────────────────────
    logger.info("=== SAST LLM Agent — AntiCRM Scan ===\n")

    if not check_lm_studio():
        logger.error(
            "LM Studio не запущен или недоступен на localhost:1234.\n"
            "Запустите LM Studio, загрузите модель и включите сервер."
        )
        sys.exit(1)

    # ── Step 1: Parse & Chunk ─────────────────────────
    logger.info("[1/6] Парсинг кода...")
    t0 = time.time()

    chunker = CodeChunker(max_chunk_size=3500)
    target = Path("test-target/backend")

    if not target.exists():
        # Fallback: scan all of test-target (no backend dir)
        logger.warning(f"{target} не найден, сканирую весь репозиторий")
        target = Path("test-target")

    chunks = chunker.scan_directory(target)
    parse_time = time.time() - t0
    logger.info(f"  -> {len(chunks)} чанков за {parse_time:.1f} сек\n")

    # ── Step 2: Build Index & Source Map ───────────────
    logger.info("[2/6] Построение индекса...")
    t0 = time.time()

    indexer = CrossFileIndex()
    indexer.index_directory(target)

    source_map: dict[str, str] = {}
    for fp in target.rglob("*"):
        if fp.is_file() and fp.suffix in (".py", ".js", ".ts", ".jsx", ".tsx"):
            try:
                source_map[str(fp)] = fp.read_text(encoding="utf-8")
            except UnicodeDecodeError:
                pass

    index_time = time.time() - t0
    logger.info(f"  -> {indexer.definition_count} определений за {index_time:.1f} сек\n")

    # ── Step 3: LLM Scan (with cache) ─────────────────
    logger.info("[3/6] LLM-анализ чанков...")
    t0 = time.time()

    client = OpenAI(base_url="http://localhost:1234/v1", api_key="lm-studio")
    cache = ResultCache(db_path=Path("cache/results.db"))

    # System prompt for SAST analysis
    system_prompt = """\
You are an expert SAST (Static Application Security Testing) auditor. \
Analyze the provided code snippet for vulnerabilities matching OWASP Top 10 (2021) and CWE Top 25.

Return STRICT JSON:
{
  "vulnerabilities": [
    {
      "cwe_id": "CWE-XX",
      "owasp_category": "Axx:2021-Category_Name",
      "severity": "CRITICAL|HIGH|MEDIUM|LOW",
      "line_start": <int>,
      "line_end": <int>,
      "confidence": <float 0.0-1.0>,
      "remediation": "<string>"
    }
  ],
  "scan_metadata": {"status": "success", "chunks_scanned": 1, "error": null}
}

If no vulnerability found, return empty vulnerabilities list with status "success".
"""

    raw_findings: list[dict] = []
    cache_hits = 0
    scan_errors = 0

    for i, chunk in enumerate(chunks):
        # Check cache first
        cached = cache.get(chunk.chunk_hash)
        if cached:
            cache_hits += 1
            result = cached
        else:
            try:
                user_prompt = f"Language: {chunk.language}\n\nCode:\n```{chunk.language.lower()}\n{chunk.code}\n```"

                resp = client.chat.completions.create(
                    model="local-model",
                    messages=[
                        {"role": "system", "content": system_prompt},
                        {"role": "user", "content": user_prompt},
                    ],
                    temperature=0.1,
                    max_tokens=2048,
                    response_format={"type": "json_object"},
                    timeout=60,
                )

                result = resp.choices[0].message.content.strip()
                # Parse and cache
                import json
                parsed = json.loads(result)
                cache.set(chunk.chunk_hash, chunk.file_path, parsed)
            except Exception as exc:
                scan_errors += 1
                logger.warning(f"  Chunk {i+1}/{len(chunks)} failed: {exc}")
                continue

        # Extract vulnerabilities from result
        try:
            import json
            if isinstance(result, str):
                data = json.loads(result)
            else:
                data = result

            for vuln in data.get("vulnerabilities", []):
                vuln["file_path"] = chunk.file_path
                raw_findings.append(vuln)
        except Exception as exc:
            logger.warning(f"  Failed to parse LLM response: {exc}")

    scan_time = time.time() - t0
    logger.info(
        f"  -> {len(raw_findings)} сырых находок за {scan_time:.1f} сек "
        f"(cache hits: {cache_hits}, errors: {scan_errors})\n"
    )

    # ── Step 4: FP Filter ─────────────────────────────
    logger.info("[4/6] Фильтрация ложных срабатываний...")
    fp_filter = FalsePositiveFilter()
    cleaned = fp_filter.filter_findings(raw_findings, source_map)
    removed = len(raw_findings) - len(cleaned)
    logger.info(f"  -> Удалено {removed} FP ({100*removed/max(len(raw_findings),1):.1f}%)\n")

    # ── Step 5: CWE Enrichment + Severity Calc ────────
    logger.info("[5/6] Обогащение и расчёт severity...")
    cwe_mapper = CweOwaspMapper(config_path=Path("configs/cwe_owasp_mapping.yaml"))
    severity_calc = SeverityCalculator()

    enriched = cwe_mapper.enrich_batch(cleaned)
    scored = severity_calc.process_batch(enriched)
    logger.info(f"  -> {len(scored)} финальных находок\n")

    # ── Step 6: SARIF Report ──────────────────────────
    logger.info("[6/6] Генерация отчёта...")
    reporter = SarifReporter(output_path=Path("reports/anticrm-sarif.json"))
    report_path = reporter.generate(scored)

    total_time = time.time() - t0 if 't0' in dir() else 0
    logger.info(f"\n=== Scan Complete ===")
    logger.info(f"Total findings: {len(scored)}")
    logger.info(f"SARIF report: {report_path}")
    logger.info(f"Cache stats: {cache.stats()}")

    # Print summary table
    if scored:
        print("\n--- Top Findings ---")
        for f in scored[:10]:
            print(
                f"  [{f.get('final_severity', f.get('severity'))}] "
                f"{f['cwe_id']} @ {f.get('file_path', 'unknown')} "
                f"(confidence: {f.get('confidence', '?')})"
            )


if __name__ == "__main__":
    run_scan()