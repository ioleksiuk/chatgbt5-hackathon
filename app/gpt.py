from __future__ import annotations

import os
import re
from typing import List, Tuple, Optional

from openai import OpenAI

from .models import ScanIssue


HEADING_RE = re.compile(r"^\s*#{1,6}\s*(executive summary|prioritized remediation actions)\s*$", re.I)
BULLET_RE = re.compile(r"^\s*(?:-\s+|\d+[\.)]\s+)(.*)$")


async def summarize_with_gpt(target_url: str, issues: List[ScanIssue], api_key_override: Optional[str] = None) -> Tuple[str, List[str]]:
    api_key = api_key_override or os.getenv("OPENAI_API_KEY")
    model = os.getenv("OPENAI_MODEL", "gpt-5")
    fallback_model = os.getenv("OPENAI_FALLBACK_MODEL", "gpt-4o-mini")

    if not api_key:
        summary = (
            "No OpenAI API key configured. The scan identified potential issues; "
            "please review the findings and apply standard OWASP remediation guidance."
        )
        rem = [
            "Enable HSTS and set security headers (CSP, X-Frame-Options, X-Content-Type-Options).",
            "Serve all pages over HTTPS and mark cookies Secure/HttpOnly/SameSite.",
            "Review third-party scripts and enable SRI where possible.",
        ]
        return summary, rem

    client = OpenAI(api_key=api_key)

    issues_bullets = "\n".join(
        f"- [{i.severity.upper()}] {i.category} — {i.title}: {i.description} (url={i.url or 'n/a'})"
        for i in issues[:200]
    )

    messages = [
        {
            "role": "system",
            "content": (
                "You are a seasoned application security engineer. "
                "Create concise, executive-ready summaries and prioritized remediation steps."
            ),
        },
        {
            "role": "user",
            "content": (
                f"Target URL: {target_url}\n\n"
                "Findings (heuristic, non-invasive):\n" + issues_bullets +
                "\n\nProduce: 1) a brief executive summary (<=150 words), "
                "2) a prioritized list of 5-10 remediation actions."
            ),
        },
    ]

    def run(model_name: str) -> Tuple[str, List[str]]:
        resp = client.chat.completions.create(
            model=model_name,
            messages=messages,
            temperature=0.2,
        )
        text = resp.choices[0].message.content.strip()
        parts = text.split("\n")
        summary_lines: List[str] = []
        bullets: List[str] = []
        in_bullets = False
        for line in parts:
            # Strip markdown headings we will render ourselves
            if HEADING_RE.match(line):
                # switch to bullets when we see the remediation heading
                if "remediation" in line.lower():
                    in_bullets = True
                continue
            m = BULLET_RE.match(line)
            if m:
                in_bullets = True
                content = m.group(1).strip()
                if content:
                    bullets.append(content)
                continue
            if in_bullets:
                # tolerate wrapped bullet text lines
                if line.strip():
                    if bullets:
                        bullets[-1] = (bullets[-1] + " " + line.strip()).strip()
                continue
            if line.strip():
                summary_lines.append(line.strip())
        summary = "\n".join(summary_lines).strip()
        return summary or text, bullets

    try:
        return run(model)
    except Exception:
        try:
            return run(fallback_model)
        except Exception:
            summary = (
                "AI summary unavailable. Review findings and apply OWASP Top 10 mitigations."
            )
            rem = [
                "Set robust security headers and enforce HTTPS.",
                "Audit authentication and access control.",
                "Update vulnerable libraries and tighten CORS/CSP.",
            ]
            return summary, rem
