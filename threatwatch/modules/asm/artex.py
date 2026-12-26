"""ARTEX engine for the autonomous pentest feature.

`ARTEX <https://github.com/BaaRai/ARTEX>`_ is a separate, self-hosted autonomous penetration
testing service (Go + Next.js + PostgreSQL, AGPL-3.0). ThreatWatch does **not** bundle any ARTEX
code: this module is a thin async client that drives a running ARTEX instance over its
authenticated HTTP API and folds the evidence-backed findings it returns back into ThreatWatch's
normal ASM pipeline (:class:`AsmScan` / :class:`AsmFinding`), exactly like the built-in Claude
Agent SDK driver in :mod:`.pentest`. Talking to ARTEX only over the network keeps ThreatWatch MIT
and respects ARTEX's AGPL licence (its code stays a separate process).

API surface used (all under ``/api``, Bearer-JWT authenticated):

* ``GET  /api/health``                         - connectivity / auth check
* ``POST /api/tasks``                          - create a task {name, description, goal, task_mode?, coverage_profile?}
* ``GET  /api/tasks/{id}``                     - task status: created | running | paused | done | failed
* ``GET  /api/exploration/findings?task={id}`` - findings for a task
* ``GET  /api/report?task={id}``               - structured report (stored for audit)

Safety: ARTEX enforces its asset *target-gate* approvals in its own web UI (by design they are not
exposed over the API). If a task is created with the target gate enabled, it will sit in ``created``
/ ``paused`` until an operator approves the scope in ARTEX. ThreatWatch still applies its own
authorisation gate (``--i-am-authorized`` / ``authorized: true``) before a task is ever created.
"""

from __future__ import annotations

import asyncio
import json
import logging
import time
from dataclasses import dataclass
from pathlib import Path

from ...core import http
from . import owasp

log = logging.getLogger(__name__)

RAW_FILE = "artex.json"  # full ARTEX task + findings + report, written for audit

# Task states ARTEX reports (server/dto.go): created | running | paused | done | failed.
_TERMINAL = {"done", "failed", "cancelled", "canceled", "error", "aborted"}
# Finding statuses ARTEX considers dismissed - not ingested as real findings.
_DISMISSED = {"false_positive", "ignored", "duplicate"}


class ArtexError(RuntimeError):
    """ARTEX is not configured, unreachable, or returned an error."""


@dataclass
class ArtexResult:
    """Shape-compatible with :class:`pentest.AgentRun` so the ingestion path is identical."""

    findings: list[dict]
    coverage: object
    summary_text: str
    transcript_path: str | None
    error: str | None = None


def _base_url(settings) -> str:
    url = (settings.artex_url or "").strip().rstrip("/")
    if not url:
        raise ArtexError(
            "ARTEX engine selected but TW_ARTEX_URL is not set. Point it at a running ARTEX server, "
            "e.g. TW_ARTEX_URL=http://127.0.0.1:8787 (see https://github.com/BaaRai/ARTEX)."
        )
    if "@" in url.split("//", 1)[-1].split("/", 1)[0]:
        raise ArtexError("TW_ARTEX_URL must not embed credentials; set TW_ARTEX_TOKEN instead.")
    return url


def _client(settings):
    """ARTEX API client. Redirects are refused so the Bearer token cannot leak to another origin."""
    headers = {"Accept": "application/json"}
    if settings.artex_token:
        headers["Authorization"] = f"Bearer {settings.artex_token}"
    return http.client(
        timeout=max(30, settings.artex_poll_interval + 10),
        verify=settings.artex_verify_tls,
        follow_redirects=False,
        headers=headers,
    )


def _check_status(resp) -> None:
    if 300 <= resp.status_code < 400:
        raise ArtexError(f"ARTEX returned redirect HTTP {resp.status_code} (refused to protect the token)")
    if resp.status_code == 401:
        raise ArtexError("ARTEX rejected the token (HTTP 401): check TW_ARTEX_TOKEN.")
    if resp.status_code == 403:
        raise ArtexError("ARTEX denied the request (HTTP 403): the operator token lacks this permission.")
    if resp.status_code >= 400:
        raise ArtexError(f"ARTEX API HTTP {resp.status_code}: {resp.text[:300]}")


def build_task(target) -> dict:
    """The ARTEX task body for an authorised ThreatWatch target. Pure/testable: no I/O."""
    scope = ", ".join(target.scope_hosts)
    description = (
        f"Authorised web-application penetration test commissioned by ThreatWatch.\n"
        f"Primary target: {target.url}\n"
        f"IN-SCOPE HOSTS (and ONLY these): {scope}\n"
        f"Rules of engagement: non-destructive only; no DoS or load testing; no data destruction or "
        f"exfiltration; no persistence; no account takeover of real users; evidence-backed, "
        f"proof-of-concept validation only. Do not touch any host outside the in-scope list."
    )
    goal = (
        f"Assess {target.url} for web-application vulnerabilities across the OWASP Top 10 and beyond "
        f"(access control, injection, auth, SSRF, misconfiguration, vulnerable components). Confine all "
        f"testing to the in-scope hosts: {scope}. Report only evidence-backed findings."
    )
    return {"name": f"ThreatWatch pentest {target.host}"[:120], "description": description, "goal": goal}


def _extract_findings(payload) -> list[dict]:
    """ARTEX may return a bare array or wrap it under a common key. Be tolerant of both."""
    if isinstance(payload, list):
        return [f for f in payload if isinstance(f, dict)]
    if isinstance(payload, dict):
        for key in ("findings", "items", "data", "results"):
            v = payload.get(key)
            if isinstance(v, list):
                return [f for f in v if isinstance(f, dict)]
    return []


def map_finding(raw: dict) -> dict:
    """Map one ARTEX finding (server/dto.go FindingDTO) onto the loose dict :func:`owasp.to_finding` reads.

    ARTEX fields: vulnclass, name, severity, status, summary, evidence, report, assets[], finding_id.
    """
    vulnclass = str(raw.get("vulnclass") or "").strip()
    title = str(raw.get("name") or "").strip() or vulnclass or "Finding"
    description = str(raw.get("summary") or raw.get("detail") or "").strip()
    report = str(raw.get("report") or "").strip()
    if report and report not in description:
        description = (description + "\n\n" + report).strip()
    status = str(raw.get("status") or "").strip().lower()
    if status and status not in ("confirmed", "resolved", "fixed"):
        description = (description + f"\n\n[ARTEX status: {status}]").strip()
    # ARTEX findings are validated by its own pipeline; a confirmed/resolved/fixed verdict maps to
    # high confidence so the OWASP severity boundary does not down-rate a real ARTEX high/critical
    # merely because its evidence lives in a report blob rather than the `evidence` field.
    confidence = "confirmed" if status in ("confirmed", "resolved", "fixed") else "high"
    return {
        # vulnclass/title carry the class so owasp.map_category can bucket it (falls back to A05).
        "category": vulnclass or title,
        "title": title,
        "severity": str(raw.get("severity") or "").strip(),
        "confidence": confidence,
        "description": description,
        "evidence": raw.get("evidence"),
        "check_id": str(raw.get("finding_id") or raw.get("id") or "").strip() or None,
    }


def ingestable(raw: dict) -> bool:
    """A real finding worth ingesting - skip ARTEX's dismissed verdicts."""
    return str(raw.get("status") or "").strip().lower() not in _DISMISSED


async def health(settings) -> dict:
    """Confirm ARTEX is reachable and the token works. Raises :class:`ArtexError` otherwise."""
    base = _base_url(settings)
    async with _client(settings) as c:
        resp = await c.get(base + "/api/health")
        _check_status(resp)
        try:
            return resp.json()
        except ValueError:
            return {"status": "ok"}


async def run(target, out_dir: Path, settings) -> ArtexResult:
    """Create an ARTEX task for the target, wait for it, and return its findings.

    `target` is a :class:`pentest.Target`. Returns an :class:`ArtexResult` whose ``findings`` are
    the loose dicts :func:`owasp.to_finding` expects, so :mod:`.pentest` ingests them unchanged.
    """
    base = _base_url(settings)
    body = dict(build_task(target))
    mode = (settings.artex_task_mode or "goal").strip().lower()
    if mode:
        body["task_mode"] = mode
    if mode == "coverage" and settings.artex_coverage_profile:
        body["coverage_profile"] = settings.artex_coverage_profile.strip()

    audit: dict = {"base_url": base, "task_body": body}
    async with _client(settings) as c:
        resp = await c.post(base + "/api/tasks", json=body)
        _check_status(resp)
        task = resp.json() if resp.content else {}
        task_id = str(task.get("id") or task.get("task_id") or "").strip()
        if not task_id:
            raise ArtexError(f"ARTEX did not return a task id: {str(task)[:200]}")
        audit["task_id"] = task_id
        log.info("artex: created task %s for %s", task_id, target.host)

        final = await _wait(c, base, task_id, settings)
        audit["task"] = final
        status = str(final.get("status") or "").strip().lower()

        fresp = await c.get(base + f"/api/exploration/findings?task={task_id}")
        _check_status(fresp)
        raw_findings = _extract_findings(fresp.json() if fresp.content else [])
        audit["findings"] = raw_findings

        report_md = ""
        try:
            rresp = await c.get(base + f"/api/report?task={task_id}")
            if rresp.status_code < 300:
                audit["report"] = rresp.json() if "json" in rresp.headers.get("content-type", "") else rresp.text
                report_md = rresp.text if isinstance(audit["report"], str) else ""
        except (ArtexError, ValueError, OSError) as exc:  # report is best-effort, never fatal
            log.debug("artex: report fetch failed for task %s: %s", task_id, exc)

    transcript = out_dir / RAW_FILE
    try:
        transcript.write_text(json.dumps(audit, indent=2, default=str), encoding="utf-8")
    except OSError:
        pass

    mapped = [map_finding(f) for f in raw_findings if ingestable(f)]
    error = None
    if status == "failed":
        error = f"ARTEX task {task_id} ended as failed: {final.get('message') or final.get('error') or ''}".strip()
    summary = (
        f"ARTEX task {task_id} finished ({status or 'unknown'}): "
        f"{len(mapped)} findings for {target.host}."
    )
    if report_md:
        summary = (summary + "\n\n" + report_md).strip()[:4000]
    return ArtexResult(findings=mapped, coverage={}, summary_text=summary[:4000],
                       transcript_path=str(transcript), error=error)


async def _wait(c, base: str, task_id: str, settings) -> dict:
    """Poll the task until it reaches a terminal state or the timeout elapses."""
    deadline = time.monotonic() + max(60, settings.artex_timeout)
    interval = max(3, settings.artex_poll_interval)
    last: dict = {}
    seen_progress = False
    while True:
        resp = await c.get(base + f"/api/tasks/{task_id}")
        _check_status(resp)
        last = resp.json() if resp.content else {}
        status = str(last.get("status") or "").strip().lower()
        if status in ("running", "paused"):
            seen_progress = True
        if status in _TERMINAL:
            return last
        if time.monotonic() >= deadline:
            # A task stuck in "created" past the timeout usually means ARTEX's human target-gate
            # approval is still pending in its web UI.
            if status == "created" and not seen_progress:
                raise ArtexError(
                    f"ARTEX task {task_id} is still awaiting approval (status={status!r}) after "
                    f"{settings.artex_timeout}s. Approve the target in the ARTEX web UI, or disable its "
                    f"target gate, then re-run."
                )
            raise ArtexError(f"ARTEX task {task_id} did not finish within {settings.artex_timeout}s (status={status!r}).")
        await asyncio.sleep(interval)
