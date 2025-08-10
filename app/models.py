from __future__ import annotations

from typing import List, Optional
from pydantic import BaseModel, HttpUrl, Field


class ScanRequest(BaseModel):
    url: HttpUrl
    # Comprehensive defaults
    max_pages: int = Field(default=50, ge=1, le=200)
    max_depth: int = Field(default=3, ge=0, le=5)
    request_timeout_seconds: float = Field(default=12.0, ge=2.0, le=60.0)
    openai_api_key: Optional[str] = None

    # Optional network port scan of target host
    port_scan: bool = False
    ports: Optional[str] = Field(
        default=None,
        description="Comma-separated list and/or ranges, e.g. '1-1024,80,443'. If omitted, a common top ports set is used.",
    )
    port_connect_timeout_seconds: float = Field(default=0.8, ge=0.1, le=5.0)
    port_concurrency: int = Field(default=200, ge=10, le=1000)


class ScanIssue(BaseModel):
    category: str
    title: str
    severity: str  # info, low, medium, high, critical
    description: str
    remediation: Optional[str] = None
    evidence: Optional[str] = None
    reference: Optional[str] = None
    url: Optional[str] = None


class ScanResult(BaseModel):
    target_url: str
    issues: List[ScanIssue]
    pages_crawled: int
    report_filename: str
    report_url: str
    gpt_summary: Optional[str] = None
    remediation_items: Optional[List[str]] = None
