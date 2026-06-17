"""FastAPI Web Server for SAST LLM Agent.

Provides a web UI and REST API for managing vulnerability scans.
"""

import asyncio
import json
import logging
import uuid
from datetime import datetime
from pathlib import Path
from typing import Optional

import httpx
from fastapi import FastAPI, BackgroundTasks, HTTPException
from fastapi.responses import HTMLResponse, JSONResponse, FileResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from src.agent.scanner import SASTScanner
from src.llm_client.client import Vulnerability

logger = logging.getLogger(__name__)

app = FastAPI(
    title="SAST LLM Agent - Web UI",
    description="Web interface for managing LLM-powered SAST scans",
    version="1.0.0",
)

# ──────────────────────────────────────────────
# State Management
# ──────────────────────────────────────────────

class ScanState:
    """Tracks active and completed scans (thread-safe)."""
    def __init__(self):
        self.scans: dict[str, dict] = {}
        import threading
        self._lock = threading.Lock()

    def create_scan(self, config: dict) -> str:
        scan_id = str(uuid.uuid4())[:8]
        with self._lock:
            self.scans[scan_id] = {
                "id": scan_id,
                "status": "pending",
                "config": config,
                "results": [],
                "error": None,
                "created_at": datetime.now().isoformat(),
                "completed_at": None,
                "progress": {"total": 0, "processed": 0, "findings": 0, "log": "Initializing..."},
            }
        return scan_id

    def update_progress(self, scan_id: str, **kwargs):
        """Thread-safe progress update."""
        with self._lock:
            if scan_id in self.scans:
                if "progress" in kwargs:
                    self.scans[scan_id]["progress"].update(kwargs.pop("progress"))
                self.scans[scan_id].update(kwargs)

    def update_scan(self, scan_id: str, **kwargs):
        with self._lock:
            if scan_id in self.scans:
                self.scans[scan_id].update(kwargs)

    def get_scan(self, scan_id: str) -> Optional[dict]:
        with self._lock:
            return self.scans.get(scan_id)

    def list_scans(self) -> list[dict]:
        with self._lock:
            return list(self.scans.values())


state = ScanState()

# ──────────────────────────────────────────────
# Pydantic Models for API
# ──────────────────────────────────────────────

class ScanRequest(BaseModel):
    api_url: str = "http://127.0.0.1:8000/v1"
    source_path: str
    confidence_threshold: float = 0.7
    concurrency: int = 4
    max_chunk_size: int = 3500
    cache_enabled: bool = True


# ──────────────────────────────────────────────
# Background Scan Task
# ──────────────────────────────────────────────

async def run_scan_background(scan_id: str, request: ScanRequest):
    """Run the SAST scan in the background."""
    scan = state.get_scan(scan_id)
    if not scan:
        return

    try:
        state.update_scan(scan_id, status="running")

        # Limit chunk size for stability
        max_chunks = 500  # Process at most 500 chunks to prevent OOM/timeouts
        
        scanner = SASTScanner(
            api_url=request.api_url,
            max_chunk_size=request.max_chunk_size,
            confidence_threshold=request.confidence_threshold,
            concurrency=request.concurrency,
            cache_enabled=request.cache_enabled,
        )

        loop = asyncio.get_event_loop()
        source_path = Path(request.source_path)

        state.update_scan(scan_id, status="scanning", progress={"total": 0, "processed": 0, "findings": 0, "log": "Parsing files..."})

        def progress_cb(**kwargs):
            state.update_progress(scan_id, progress=kwargs, status="scanning")

        # Run scan with timeout protection (30 minutes max)
        import functools
        scan_fn = functools.partial(scanner.scan_directory, progress_callback=progress_cb)

        try:
            vulnerabilities = await asyncio.wait_for(
                loop.run_in_executor(None, scan_fn, source_path),
                timeout=1800.0  # 30 minute timeout
            )
        except asyncio.TimeoutError:
            state.update_scan(
                scan_id, status="failed", error="Scan timed out (30 min limit)", 
                completed_at=datetime.now().isoformat()
            )
            return

        # Convert to dicts for JSON serialization
        results = []
        for v in vulnerabilities:
            results.append({
                "cwe_id": v.cwe_id,
                "owasp_category": v.owasp_category,
                "severity": v.severity,
                "line_start": v.line_start,
                "line_end": v.line_end,
                "confidence": v.confidence,
                "remediation": v.remediation,
                "details": v.details,
                "reasoning": v.reasoning,
                "file_path": v.file_path,
            })

        state.update_scan(
            scan_id,
            status="completed",
            results=results,
            completed_at=datetime.now().isoformat(),
            progress={"total": len(results), "processed": len(results), "findings": len(results)},
        )
        logger.info(f"Scan {scan_id} completed: {len(results)} findings")

    except Exception as e:
        logger.error(f"Scan {scan_id} failed: {e}")
        state.update_scan(
            scan_id,
            status="failed",
            error=str(e),
            completed_at=datetime.now().isoformat(),
        )


# ──────────────────────────────────────────────
# API Endpoints
# ──────────────────────────────────────────────

@app.get("/api/health")
async def health_check():
    """Check if the server is running."""
    return {"status": "ok", "timestamp": datetime.now().isoformat()}


@app.get("/api/models")
async def get_models(api_url: str = "http://127.0.0.1:8000/v1"):
    """Fetch available LLM models from the LM Studio server."""
    try:
        async with httpx.AsyncClient(timeout=10.0) as client:
            response = await client.get(f"{api_url}/models")
            response.raise_for_status()
            data = response.json()
            models = [m["id"] for m in data.get("data", [])]
            return {"models": models, "api_url": api_url}
    except Exception as e:
        raise HTTPException(status_code=502, detail=f"Cannot connect to LLM server at {api_url}: {str(e)}")


@app.post("/api/scan")
async def start_scan(request: ScanRequest, background_tasks: BackgroundTasks):
    """Start a new SAST scan in the background."""
    source_path = Path(request.source_path)
    if not source_path.exists():
        raise HTTPException(status_code=400, detail=f"Source path does not exist: {request.source_path}")
    if not source_path.is_dir():
        raise HTTPException(status_code=400, detail=f"Source path is not a directory: {request.source_path}")

    scan_id = state.create_scan(request.model_dump())
    background_tasks.add_task(run_scan_background, scan_id, request)

    return {"scan_id": scan_id, "status": "started", "message": f"Scan started for {request.source_path}"}


@app.get("/api/scan/{scan_id}")
async def get_scan_status(scan_id: str):
    """Get the status and results of a specific scan."""
    scan = state.get_scan(scan_id)
    if not scan:
        raise HTTPException(status_code=404, detail=f"Scan not found: {scan_id}")
    return scan


@app.get("/api/scan/{scan_id}/results")
async def get_scan_results(scan_id: str):
    """Get only the results (vulnerabilities) of a completed scan."""
    scan = state.get_scan(scan_id)
    if not scan:
        raise HTTPException(status_code=404, detail=f"Scan not found: {scan_id}")
    if scan["status"] != "completed":
        raise HTTPException(status_code=400, detail=f"Scan is not completed. Current status: {scan['status']}")
    return {"scan_id": scan_id, "count": len(scan["results"]), "vulnerabilities": scan["results"]}


@app.get("/api/scan/{scan_id}/sarif")
async def download_sarif(scan_id: str):
    """Download the SARIF report for a completed scan."""
    scan = state.get_scan(scan_id)
    if not scan:
        raise HTTPException(status_code=404, detail=f"Scan not found: {scan_id}")
    if scan["status"] != "completed":
        raise HTTPException(status_code=400, detail=f"Scan is not completed. Current status: {scan['status']}")

    from src.reporters.sarif import SarifReporter
    import tempfile

    vulnerabilities = [Vulnerability.model_validate(v) for v in scan["results"]]

    with tempfile.NamedTemporaryFile(mode="w", suffix=".sarif", delete=False, encoding="utf-8") as f:
        reporter = SarifReporter(Path(f.name))
        reporter.generate(vulnerabilities)
        sarif_path = f.name

    return FileResponse(
        sarif_path,
        media_type="application/json",
        filename=f"sast-report-{scan_id}.sarif",
    )


@app.get("/api/scans")
async def list_scans():
    """List all scans."""
    return {"scans": state.list_scans()}


@app.delete("/api/scan/{scan_id}")
async def delete_scan(scan_id: str):
    """Delete a scan from history."""
    if scan_id not in state.scans:
        raise HTTPException(status_code=404, detail=f"Scan not found: {scan_id}")
    del state.scans[scan_id]
    return {"status": "deleted", "scan_id": scan_id}


# ──────────────────────────────────────────────
# Web UI Routes
# ──────────────────────────────────────────────

@app.get("/", response_class=HTMLResponse)
async def index():
    """Serve the main web UI."""
    index_path = Path(__file__).parent / "static" / "index.html"
    if index_path.exists():
        return HTMLResponse(index_path.read_text(encoding="utf-8"))
    return HTMLResponse("<h1>UI not found. Please create src/web/static/index.html</h1>", status_code=404)
