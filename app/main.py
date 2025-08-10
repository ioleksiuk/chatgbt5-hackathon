from __future__ import annotations

import uuid
from pathlib import Path
from typing import Any, Dict

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates

from .models import ScanRequest, ScanResult
from .scanner import crawl_and_scan
from .gpt import summarize_with_gpt
from .reporting import generate_pdf_report

PROJECT_ROOT = Path(__file__).resolve().parents[1]
APP_DIR = PROJECT_ROOT / "app"
TEMPLATES_DIR = APP_DIR / "templates"
STATIC_DIR = APP_DIR / "static"
REPORTS_DIR = PROJECT_ROOT / "reports"

REPORTS_DIR.mkdir(parents=True, exist_ok=True)

app = FastAPI(title="AI Pentest Agent")

app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")
templates = Jinja2Templates(directory=str(TEMPLATES_DIR))


@app.get("/", response_class=HTMLResponse)
async def index(request: Request) -> Any:
    return templates.TemplateResponse("index.html", {"request": request})


@app.post("/scan", response_class=JSONResponse)
async def scan_endpoint(payload: ScanRequest) -> Dict[str, Any]:
    try:
        issues, pages_crawled, meta = await crawl_and_scan(
            target_url=str(payload.url),
            max_pages=payload.max_pages,
            max_depth=payload.max_depth,
            request_timeout_seconds=payload.request_timeout_seconds,
            port_scan=payload.port_scan,
            ports=payload.ports,
            port_connect_timeout_seconds=payload.port_connect_timeout_seconds,
            port_concurrency=payload.port_concurrency,
        )
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Scan failed: {exc}") from exc

    summary_text, remediation_items = await summarize_with_gpt(
        target_url=str(payload.url), issues=issues, api_key_override=payload.openai_api_key
    )

    report_id = uuid.uuid4().hex[:10]
    output_path = REPORTS_DIR / f"pentest_report_{report_id}.pdf"
    generate_pdf_report(
        target_url=str(payload.url),
        issues=issues,
        gpt_summary=summary_text,
        remediation_items=remediation_items,
        pages_crawled=pages_crawled,
        meta=meta,
        output_path=output_path,
    )

    result = ScanResult(
        target_url=str(payload.url),
        issues=issues,
        pages_crawled=pages_crawled,
        report_filename=output_path.name,
        report_url=f"/reports/{output_path.name}",
        gpt_summary=summary_text,
        remediation_items=remediation_items,
    )
    return result.model_dump()


@app.get("/reports/{filename}")
async def get_report(filename: str) -> Any:
    filepath = REPORTS_DIR / filename
    if not filepath.exists():
        raise HTTPException(status_code=404, detail="Not found")
    headers = {"Content-Disposition": f"inline; filename=\"{filename}\""}
    return FileResponse(path=str(filepath), media_type="application/pdf", headers=headers)
