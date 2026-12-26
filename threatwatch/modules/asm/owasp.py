"""OWASP Top 10 (2021) catalogue and normalisation of agent-reported findings.

The autonomous pentest driver (:mod:`.pentest`) asks a Claude Code agent to report what it
found as loosely-structured JSON. This module is the trusted boundary that turns that
untrusted output into the strict :class:`~threatwatch.models.AsmFinding` dict shape used by
the rest of ASM, and tracks per-category coverage so a report can state which of the ten
OWASP categories were actually exercised.

A finding dict is: ``{hostname, category, check_id, severity, title, description, evidence,
remediation, attack_techniques}`` - identical to the rules in :mod:`.checks`, so the existing
risk scorer, alerting and report renderer all work on pentest findings unchanged.

False-positive control also lives here, because this is the one place every finding (from the
built-in agent *and* from ARTEX) must pass through before it becomes an alert:

* :func:`should_ingest` drops findings the agent itself flagged as dismissed/low-confidence, and
  pure-noise entries with no content.
* :func:`to_finding` applies severity sanity: it caps vulnerability classes that scanners
  habitually over-rate (missing headers, version banners, cookie flags, ...) and refuses to let
  an *unevidenced* high/critical claim stand - the single biggest source of false high-severity
  alerts.
"""

from __future__ import annotations

import re

# Ordered OWASP Top 10 (2021). ``techniques`` are MITRE ATT&CK IDs so pentest findings render
# with the same ATT&CK links as the rest of ASM; ``cwes`` seed the evidence/reference text.
# ``tests`` are the concrete, in-scope, non-destructive checks the agent is told to work through
# for that category - they are rendered verbatim into the task prompt, so expanding them here is
# how coverage grows.
CATEGORIES: list[dict] = [
    {"id": "A01", "slug": "broken-access-control", "title": "Broken Access Control",
     "cwes": ["CWE-200", "CWE-201", "CWE-284", "CWE-639"], "techniques": ["T1190"],
     "hint": "IDOR / object-level authorisation, path traversal, forced browsing, missing function-level "
             "access control, privilege escalation, CORS misconfiguration, JWT/role tampering.",
     "tests": [
         "IDOR / BOLA: with two of your own test accounts, swap object identifiers (numeric, UUID, "
         "hashed, GraphQL global IDs) and confirm cross-account/cross-tenant read OR write.",
         "BFLA: call privileged/admin endpoints and dangerous verbs (PUT/PATCH/DELETE) as a low-"
         "privilege or unauthenticated user.",
         "Forced browsing: request endpoints/paths found in JS bundles, sitemaps, robots.txt and API "
         "specs that the UI never links.",
         "Path traversal / LFI in file, path, template or download parameters (../, encoded, null byte).",
         "JWT / cookie / role tampering: flip role/isAdmin/tenant claims; test alg:none and RS256->HS256 "
         "key confusion; replay another session's token.",
         "CORS: does the app reflect an arbitrary Origin with Access-Control-Allow-Credentials: true, or "
         "trust null / a regex-bypassing subdomain?",
     ]},
    {"id": "A02", "slug": "cryptographic-failures", "title": "Cryptographic Failures",
     "cwes": ["CWE-259", "CWE-327", "CWE-331"], "techniques": ["T1040", "T1557"],
     "hint": "Cleartext transport, weak/legacy TLS, missing HSTS, sensitive data in URLs/cookies, weak "
             "hashing, predictable tokens.",
     "tests": [
         "Sensitive data over cleartext HTTP, or mixed-content loads on an HTTPS page.",
         "TLS posture: legacy protocols (TLS 1.0/1.1), weak ciphers, invalid/expired/self-signed chain, "
         "missing HSTS (configuration-level - rate accordingly, see the severity rubric).",
         "Secrets in the clear: tokens/session IDs/PII in URLs, GET query strings, referrers or cacheable "
         "responses; API keys or credentials embedded in JS/responses.",
         "Token entropy: sample several password-reset/verification/session tokens and check they are "
         "unpredictable (not sequential, timestamp- or user-id-derived).",
     ]},
    {"id": "A03", "slug": "injection", "title": "Injection",
     "cwes": ["CWE-79", "CWE-89", "CWE-78", "CWE-94"], "techniques": ["T1190", "T1059"],
     "hint": "SQL/NoSQL injection, OS command injection, XSS (reflected/stored/DOM), SSTI, LDAP/header "
             "injection. Use safe, non-destructive proof payloads only.",
     "tests": [
         "SQLi: error-, boolean- and time-based probes (safe, bounded delays only) on query params, path "
         "segments, headers and JSON/body fields.",
         "NoSQL injection: operator injection ($ne/$gt/$where/$regex) and type juggling in JSON bodies.",
         "XSS: reflected, stored and DOM; context-aware payloads; trace user input into JS sinks "
         "(innerHTML, document.write, eval) found in the bundles.",
         "SSTI: {{7*7}} / ${7*7} / <%= 7*7 %> in any input echoed through a server-side template.",
         "OS command injection: safe separators with a tiny, bounded sleep as proof - never destructive.",
         "CRLF / header / host-header injection and LDAP/XPath injection where that surface exists.",
     ]},
    {"id": "A04", "slug": "insecure-design", "title": "Insecure Design",
     "cwes": ["CWE-209", "CWE-256", "CWE-501", "CWE-522", "CWE-770", "CWE-841"], "techniques": ["T1190"],
     "hint": "Missing rate limiting, abusable business logic, weak recovery flows, mass assignment, "
             "trust-boundary gaps visible from the outside.",
     "tests": [
         "Missing rate limiting on login, OTP/2FA, password reset and other costly endpoints "
         "(demonstrate the keyspace is open - do NOT actually brute-force a real account).",
         "Business-logic abuse: price/quantity/currency tampering, negative amounts, coupon/voucher "
         "stacking, replay of one-time actions, workflow-step skipping.",
         "Mass assignment / over-posting: add hidden fields (role, is_admin, verified, balance, "
         "price) to a request the UI does not expose.",
         "Race conditions on limited resources (single-use coupon, balance, invite) via parallel "
         "requests.",
     ]},
    {"id": "A05", "slug": "security-misconfiguration", "title": "Security Misconfiguration",
     "cwes": ["CWE-16", "CWE-611", "CWE-548"], "techniques": ["T1190", "T1133"],
     "hint": "Default creds, verbose errors/stack traces, directory listing, exposed admin/debug panels, "
             "exposed VCS/config/backups, missing security headers, dangerous methods, XXE.",
     "tests": [
         "Exposed sensitive files/endpoints: /.git/, /.env, backups (.bak/.old/.zip), /actuator, "
         "/debug, swagger/openapi, admin consoles, phpinfo.",
         "Default or weak credentials on any discovered admin/management panel (try a small, safe set "
         "- never a brute-force run).",
         "Verbose errors / stack traces / framework debug pages that leak paths, versions or secrets.",
         "Directory listing / autoindex on static roots.",
         "Dangerous HTTP methods (TRACE, PUT, DELETE) and missing/weak security headers "
         "(rate per the rubric - these are rarely high on their own).",
         "XXE on any XML/SVG/DOCX/SOAP intake; open cloud-metadata exposure via a proxy/SSRF misconfig.",
     ]},
    {"id": "A06", "slug": "vulnerable-components", "title": "Vulnerable and Outdated Components",
     "cwes": ["CWE-1104", "CWE-937"], "techniques": ["T1190", "T1203"],
     "hint": "Outdated server/framework/library versions with known CVEs (prefer KEV), exposed version "
             "banners, known-vulnerable client-side libraries, abandoned dependencies.",
     "tests": [
         "Fingerprint server, framework, CMS and JS library versions passively (headers, bundles, "
         "error pages, /package.json, source maps).",
         "Map confirmed versions to published CVEs; prioritise CISA KEV and anything with a public "
         "exploit. Report the evidenced version + the specific CVE, not a guess.",
         "Known-vulnerable front-end libraries (jQuery/Angular/lodash/etc.) via their version strings.",
     ]},
    {"id": "A07", "slug": "auth-failures", "title": "Identification and Authentication Failures",
     "cwes": ["CWE-287", "CWE-307", "CWE-384", "CWE-620", "CWE-640"], "techniques": ["T1110", "T1078", "T1212"],
     "hint": "Weak lockout/rate limit, weak password policy, session fixation, predictable session IDs, "
             "missing MFA, flawed password reset, OAuth/SSO flaws, user enumeration.",
     "tests": [
         "Session fixation (session ID not rotated on login) and failure to invalidate the session on "
         "logout / password change.",
         "Password-reset flaws: host-header poisoning of the reset link, token reuse / no expiry / "
         "predictable token, reset without old-password, response differences that enumerate users.",
         "MFA/2FA: is it enforced on every sensitive flow, or bypassable by skipping the step, altering "
         "the response, or hitting the post-MFA endpoint directly?",
         "OAuth/SSO: redirect_uri validation, missing/weak state (CSRF), token leakage via Referer or "
         "open redirect, code reuse.",
         "User enumeration via distinct error text or response timing (demonstrate, do not mass-test).",
     ]},
    {"id": "A08", "slug": "integrity-failures", "title": "Software and Data Integrity Failures",
     "cwes": ["CWE-345", "CWE-494", "CWE-502"], "techniques": ["T1195", "T1554"],
     "hint": "Insecure deserialization, unsigned/auto-updates, untrusted CI/CD or plugin sources, missing "
             "subresource integrity.",
     "tests": [
         "Insecure deserialization markers: Java (rO0/ac ed), PHP (O:), Python pickle, .NET "
         "ViewState / __VIEWSTATE (signed vs encrypted), Node - in cookies, params or uploads.",
         "Third-party scripts loaded without Subresource Integrity from a mutable origin.",
         "Update/plugin/import channels that accept unsigned or attacker-controlled content.",
     ]},
    {"id": "A09", "slug": "logging-monitoring-failures", "title": "Security Logging and Monitoring Failures",
     "cwes": ["CWE-117", "CWE-532", "CWE-778"], "techniques": [],
     "hint": "Externally observable gaps only: no lockout/alert on attack traffic, sensitive data in "
             "client-visible logs/responses. Do not attempt to assess internal logging.",
     "tests": [
         "No observable lockout, throttling or challenge after a burst of failed auth attempts.",
         "Sensitive data (tokens, PII, internal paths, SQL) echoed into client-visible logs or error "
         "responses.",
     ]},
    {"id": "A10", "slug": "ssrf", "title": "Server-Side Request Forgery (SSRF)",
     "cwes": ["CWE-918"], "techniques": ["T1190"],
     "hint": "URL/webhook/import/preview features that fetch attacker-supplied URLs; test only against "
             "your own collaborator endpoint, never someone else's internal ranges.",
     "tests": [
         "Any feature that fetches a URL you supply: webhooks, link preview, PDF/screenshot/image "
         "import, SSO metadata, XML/SVG. Point it ONLY at a collaborator endpoint you control.",
         "Blind SSRF confirmed out-of-band (DNS/HTTP callback to your collaborator).",
         "Filter-bypass detection (not exploitation): redirects, alternate IP encodings, non-HTTP "
         "schemes - demonstrate the fetch, never pivot into real internal/third-party ranges.",
     ]},
]

BY_ID = {c["id"]: c for c in CATEGORIES}
_BY_SLUG = {c["slug"]: c for c in CATEGORIES}

_SEV_ALIASES = {
    "informational": "info", "information": "info", "none": "info", "note": "info", "negligible": "info",
    "warning": "low", "minor": "low", "moderate": "medium", "medium": "medium", "med": "medium",
    "important": "high", "severe": "high", "crit": "critical", "blocker": "critical",
}
VALID_SEVERITIES = {"info", "low", "medium", "high", "critical"}
_SEV_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


def normalize_severity(value: str | None, cvss: float | None = None) -> str:
    """Map an agent-supplied severity (or CVSS base score) onto ThreatWatch's five levels."""
    if value:
        v = str(value).strip().lower()
        if v in VALID_SEVERITIES:
            return v
        if v in _SEV_ALIASES:
            return _SEV_ALIASES[v]
    if cvss is not None:
        try:
            score = float(cvss)
        except (TypeError, ValueError):
            score = -1.0
        if score >= 9.0:
            return "critical"
        if score >= 7.0:
            return "high"
        if score >= 4.0:
            return "medium"
        if score > 0.0:
            return "low"
    return "info"


# --------------------------------------------------------------------------- confidence

_CONFIDENCE_RANK = {"tentative": 0, "low": 1, "medium": 2, "high": 3, "confirmed": 4}
_CONFIDENCE_ALIASES = {
    "false-positive": "tentative", "false_positive": "tentative", "falsepositive": "tentative",
    "fp": "tentative", "speculative": "tentative", "unconfirmed": "tentative", "theoretical": "tentative",
    "guess": "tentative", "suspected": "low", "possible": "low", "maybe": "low", "weak": "low",
    "likely": "medium", "probable": "medium", "moderate": "medium",
    "strong": "high", "firm": "high",
    "proven": "confirmed", "verified": "confirmed", "validated": "confirmed", "certain": "confirmed",
    "definite": "confirmed", "confirmed-exploit": "confirmed",
}


def normalize_confidence(value, default: str = "medium") -> str:
    """Map an agent-supplied confidence onto tentative|low|medium|high|confirmed.

    Absent/blank confidence returns ``default`` (we do not punish an agent that simply omitted
    the field). A numeric value is read as a 0-1 probability (or a 0-100 percentage).
    """
    if value is None:
        return default
    v = str(value).strip().lower()
    if not v:
        return default
    if v in _CONFIDENCE_RANK:
        return v
    if v in _CONFIDENCE_ALIASES:
        return _CONFIDENCE_ALIASES[v]
    try:
        f = float(v.rstrip("%"))
    except ValueError:
        return default
    if f > 1.0:
        f /= 100.0
    if f >= 0.9:
        return "confirmed"
    if f >= 0.7:
        return "high"
    if f >= 0.4:
        return "medium"
    if f >= 0.2:
        return "low"
    return "tentative"


# Agent verdicts that mean "do not treat this as a real finding".
_DISMISSED_VERDICTS = {
    "false_positive", "false-positive", "falsepositive", "fp", "duplicate", "dup", "ignored",
    "ignore", "wontfix", "won't-fix", "not-applicable", "not_applicable", "na", "n/a",
    "rejected", "discarded", "invalid", "no-issue", "none",
}
_CONTENT_KEYS = ("title", "name", "description", "detail", "summary", "evidence", "poc", "proof")


def should_ingest(raw: dict, min_confidence: str = "low") -> bool:
    """Decide whether an untrusted agent finding is worth turning into an AsmFinding.

    Drops three kinds of noise before anything is normalised, alerted or risk-scored:

    * entries the agent itself marked dismissed (``false_positive: true``, or a verdict/status in
      the dismissed set);
    * entries below ``min_confidence`` (default ``"low"`` - i.e. only explicitly *tentative* /
      speculative / theoretical findings are dropped; an omitted confidence counts as medium);
    * empty entries with no human-meaningful content at all.
    """
    if not isinstance(raw, dict):
        return False
    for flag in ("false_positive", "is_false_positive", "fp"):
        if raw.get(flag) is True:
            return False
    verdict = str(raw.get("verdict") or raw.get("status") or raw.get("triage") or "").strip().lower()
    if verdict in _DISMISSED_VERDICTS:
        return False
    if not any(str(raw.get(k) or "").strip() for k in _CONTENT_KEYS):
        return False
    conf = normalize_confidence(raw.get("confidence"))
    floor = _CONFIDENCE_RANK.get(str(min_confidence or "").strip().lower(), _CONFIDENCE_RANK["low"])
    return _CONFIDENCE_RANK[conf] >= floor


# --------------------------------------------------------------------------- severity sanity

# Vulnerability classes that automated tooling and eager agents habitually over-rate. Each entry
# is (substrings, max_severity): if any substring appears in the finding's title/class text, the
# severity is capped at max_severity. These are config/best-practice weaknesses whose *inherent*
# impact is bounded regardless of how the finding was labelled - capping them is the main lever
# for cutting false high/critical alerts without touching genuine access-control/injection/RCE
# findings. Ordered most-specific first; the first match wins.
_OVERRATED_CAPS: list[tuple[tuple[str, ...], str]] = [
    (("missing security header", "security headers missing", "security header not", "missing header",
      "x-frame-options", "x-content-type-options", "referrer-policy", "permissions-policy",
      "x-xss-protection", "content-security-policy header", "csp header", "missing csp",
      "csp not set", "no content security policy"), "medium"),
    (("missing hsts", "hsts not", "hsts header", "strict-transport-security",
      "no hsts"), "medium"),
    (("clickjack", "x-frame"), "medium"),
    (("cookie without httponly", "cookie without secure", "cookie without samesite", "missing httponly",
      "missing secure flag", "missing samesite", "httponly flag", "secure flag", "samesite flag",
      "insecure cookie"), "medium"),
    (("directory listing", "autoindex", "directory browsing"), "medium"),
    (("verbose error", "stack trace", "error disclosure", "detailed error", "debug page"), "medium"),
    (("tls 1.0", "tls 1.1", "tlsv1.0", "tlsv1.1", "tls1.0", "tls1.1", "weak cipher", "weak tls",
      "sweet32", "beast attack", "self-signed", "self signed", "expired certificate",
      "certificate expired", "rc4", "3des"), "medium"),
    (("version disclosure", "version banner", "banner disclosure", "server banner", "server version",
      "software version disclosure", "x-powered-by", "technology disclosure", "fingerprint"), "low"),
    (("autocomplete", "form autocomplete"), "low"),
    (("robots.txt", "clickable email", "missing dnssec", "missing caa", "cacheable https",
      "server header", "http trace enabled"), "low"),
]


def _overrated_cap(text: str) -> str | None:
    for subs, cap in _OVERRATED_CAPS:
        if any(s in text for s in subs):
            return cap
    return None


def sanitize_severity(severity: str, class_text: str, has_evidence: bool, confidence: str) -> tuple[str, str | None]:
    """Hold agent-reported severity to what the evidence and the vulnerability class can justify.

    Returns ``(severity, note)`` where ``note`` (if any) explains an adjustment so it stays in the
    finding's description for the auditor. Two independent rules, both lowering only:

    1. Over-rated classes (missing headers, version banners, cookie flags, TLS config, ...) are
       capped at their inherent ceiling.
    2. A high/critical claim with no proof-of-concept evidence and less-than-high confidence is
       held at medium - an unevidenced critical is the classic false positive.
    """
    note = None
    cap = _overrated_cap(class_text)
    if cap and _SEV_RANK[severity] > _SEV_RANK[cap]:
        severity = cap
        note = f"severity capped at {cap}: this class's inherent impact is bounded"
    # The evidence gate only relaxes for high/confirmed confidence - an unevidenced,
    # not-highly-confident high/critical is held at medium.
    if (severity in ("high", "critical") and not has_evidence
            and _CONFIDENCE_RANK.get(confidence, _CONFIDENCE_RANK["medium"]) < _CONFIDENCE_RANK["high"]):
        severity = "medium"
        note = "held at medium: a high/critical claim needs proof-of-concept evidence"
    return severity, note


_ID_RE = re.compile(r"a(\d{1,2})", re.I)

# Free-text -> OWASP id. Ordered longest/most-specific keys first so e.g. "command injection" wins
# over a bare "injection" and "access control" is not shadowed. Checked after id/slug/title.
_CATEGORY_KEYWORDS: list[tuple[str, str]] = [
    ("broken access control", "A01"), ("access control", "A01"), ("authorization", "A01"),
    ("authorisation", "A01"), ("privilege escalation", "A01"), ("priv esc", "A01"), ("bola", "A01"),
    ("bfla", "A01"), ("idor", "A01"), ("insecure direct object", "A01"), ("forced browsing", "A01"),
    ("mass assignment", "A01"), ("path traversal", "A01"), ("directory traversal", "A01"),
    ("lfi", "A01"), ("local file inclusion", "A01"), ("cors", "A01"), ("jwt", "A01"),
    ("json web token", "A01"), ("tenant", "A01"), ("open redirect", "A01"),
    ("server-side request forgery", "A10"), ("ssrf", "A10"),
    ("command injection", "A03"), ("os command", "A03"), ("rce", "A03"),
    ("prototype pollution", "A03"),
    ("remote code execution", "A03"), ("code injection", "A03"), ("sql injection", "A03"),
    ("sqli", "A03"), ("nosql", "A03"), ("ssti", "A03"), ("template injection", "A03"),
    ("cross-site scripting", "A03"), ("cross site scripting", "A03"), ("xss", "A03"),
    ("ldap injection", "A03"), ("xpath", "A03"), ("crlf", "A03"), ("header injection", "A03"),
    ("injection", "A03"),
    ("rate limit", "A04"), ("rate-limit", "A04"), ("business logic", "A04"), ("race condition", "A04"),
    ("insecure design", "A04"), ("workflow", "A04"),
    ("cryptograph", "A02"), ("cleartext", "A02"), ("plaintext", "A02"), ("weak hash", "A02"),
    ("tls", "A02"), ("ssl", "A02"), ("hsts", "A02"), ("certificate", "A02"), ("predictable token", "A02"),
    ("default credential", "A05"), ("default password", "A05"), ("misconfig", "A05"),
    ("security header", "A05"), ("header", "A05"), ("xxe", "A05"), ("xml external", "A05"),
    ("directory listing", "A05"), ("exposed", "A05"), ("debug", "A05"), ("actuator", "A05"),
    (".git", "A05"), (".env", "A05"), ("backup file", "A05"), ("clickjack", "A05"),
    ("request smuggling", "A05"), ("smuggling", "A05"), ("cache poison", "A05"),
    ("cache deception", "A05"), ("host header", "A05"),
    ("vulnerable component", "A06"), ("outdated", "A06"), ("component", "A06"), ("cve-", "A06"),
    ("known vulnerab", "A06"), ("end of life", "A06"), ("end-of-life", "A06"), ("eol ", "A06"),
    ("deserial", "A08"), ("viewstate", "A08"), ("insecure deserial", "A08"),
    ("subresource integrity", "A08"), ("unsigned", "A08"), ("supply chain", "A08"),
    ("authentication", "A07"), ("session fixation", "A07"), ("session", "A07"), ("mfa", "A07"),
    ("2fa", "A07"), ("two-factor", "A07"), ("oauth", "A07"), ("sso", "A07"), ("saml", "A07"),
    ("password reset", "A07"), ("password policy", "A07"), ("brute force", "A07"), ("brute-force", "A07"),
    ("credential stuffing", "A07"), ("user enumeration", "A07"), ("account takeover", "A07"),
    ("login", "A07"), ("password", "A07"), ("auth", "A07"),
    ("logging", "A09"), ("monitoring", "A09"), ("audit log", "A09"),
    ("crypto", "A02"), ("cve", "A06"),
]


def map_category(value: str | None) -> dict:
    """Resolve an agent-claimed OWASP category (id, slug, or free text) to a catalogue entry.

    Falls back to A05 (Security Misconfiguration) - the broadest bucket - when nothing matches,
    so a finding is never silently dropped for a malformed category label.
    """
    if value:
        v = str(value).strip().lower()
        m = _ID_RE.search(v.replace(":", "").replace(" ", ""))
        if m:
            cid = f"A{int(m.group(1)):02d}"
            if cid in BY_ID:
                return BY_ID[cid]
        if v in _BY_SLUG:
            return _BY_SLUG[v]
        for cat in CATEGORIES:
            if cat["slug"].replace("-", " ") in v or cat["title"].lower() in v:
                return cat
        for kw, cid in _CATEGORY_KEYWORDS:
            if kw in v:
                return BY_ID[cid]
    return BY_ID["A05"]


def _slugify(text: str, fallback: str) -> str:
    s = re.sub(r"[^a-z0-9]+", "-", str(text or "").lower()).strip("-")
    return (s or fallback)[:40]


def to_finding(raw: dict, default_host: str, min_confidence: str = "low") -> dict:
    """Normalise one untrusted agent finding into the AsmFinding dict shape.

    Never trusts the agent for the hostname: callers pass the authorised in-scope host and any
    host the agent names outside that set is ignored in favour of ``default_host``. Also never
    trusts the agent's severity blindly - see :func:`sanitize_severity`.

    ``min_confidence`` is accepted so a caller can note sub-threshold confidence in the finding;
    the hard drop is done earlier by :func:`should_ingest`.
    """
    cat = map_category(raw.get("owasp") or raw.get("category") or raw.get("type"))
    title = str(raw.get("title") or raw.get("name") or cat["title"]).strip()[:500] or cat["title"]
    slug = _slugify(raw.get("check_id") or raw.get("id") or title, cat["slug"])
    check_id = f"{cat['id'].lower()}-{slug}"[:60]

    cwe = raw.get("cwe")
    refs = []
    if cwe:
        refs.append(str(cwe) if str(cwe).upper().startswith("CWE") else f"CWE-{cwe}")
    cves = raw.get("cves") or raw.get("cve")
    if isinstance(cves, str):
        cves = [cves]
    if isinstance(cves, list):
        refs.extend(str(c).strip() for c in cves if c)

    evidence = str(raw.get("evidence") or raw.get("poc") or raw.get("proof") or "").strip()[:4000] or None

    # Severity sanity: normalise, then hold to what evidence + the vulnerability class justify.
    severity = normalize_severity(raw.get("severity"), raw.get("cvss"))
    confidence = normalize_confidence(raw.get("confidence"))
    class_text = f"{title} {raw.get('owasp') or ''} {raw.get('category') or ''} {raw.get('type') or ''}".lower()
    severity, sev_note = sanitize_severity(severity, class_text, bool(evidence), confidence)

    description = str(raw.get("description") or raw.get("detail") or "").strip()[:4000]
    impact = str(raw.get("impact") or "").strip()
    if impact and impact.lower() not in description.lower():
        description = (description + f"\n\nImpact: {impact}").strip()
    annotations = []
    if confidence != "medium":
        annotations.append(f"confidence: {confidence}")
    if sev_note:
        annotations.append(sev_note)
    if refs:
        annotations.append(f"References: {', '.join(refs)}")
    if annotations:
        description = (description + "\n\n" + " | ".join(annotations)).strip()

    return {
        "hostname": default_host,
        "category": f"owasp-{cat['id'].lower()}",
        "check_id": check_id,
        "severity": severity,
        "title": f"{cat['id']}: {title}"[:500],
        "description": description or cat["hint"],
        "evidence": evidence,
        "remediation": str(raw.get("remediation") or raw.get("fix") or "").strip()[:4000] or None,
        "attack_techniques": list(cat["techniques"]),
    }


def ingest_findings(raw_findings, default_host: str, min_confidence: str = "low") -> tuple[list[dict], int]:
    """Filter + normalise a batch of untrusted findings. Returns ``(findings, suppressed_count)``.

    ``suppressed_count`` is how many raw entries :func:`should_ingest` dropped as dismissed,
    sub-confidence or empty - surfaced in the scan summary so the operator can see the pentest's
    false-positive filtering at work.
    """
    raw_findings = raw_findings or []
    kept = [r for r in raw_findings if isinstance(r, dict) and should_ingest(r, min_confidence)]
    findings = [to_finding(r, default_host, min_confidence) for r in kept]
    return findings, len(raw_findings) - len(kept)


def coverage_skeleton() -> dict:
    """A per-category coverage map, every category starting as ``not-tested``."""
    return {c["id"]: {"title": c["title"], "slug": c["slug"], "status": "not-tested", "notes": ""}
            for c in CATEGORIES}


_COVERAGE_STATES = {"tested", "not-tested", "not-applicable", "finding", "error"}


def merge_coverage(skeleton: dict, agent_coverage, finding_cats: set[str]) -> dict:
    """Fold the agent's self-reported coverage and the categories that produced findings into the map."""
    items = []
    if isinstance(agent_coverage, dict):
        items = agent_coverage.items()
    elif isinstance(agent_coverage, list):
        items = [(e.get("owasp") or e.get("category"), e) for e in agent_coverage if isinstance(e, dict)]
    for key, val in items:
        cat = map_category(key)
        entry = skeleton.get(cat["id"])
        if not entry:
            continue
        if isinstance(val, dict):
            status = str(val.get("status", "tested")).lower()
            entry["notes"] = str(val.get("notes") or val.get("note") or "")[:500]
        else:
            status = str(val).lower()
        entry["status"] = status if status in _COVERAGE_STATES else "tested"
    for cid in finding_cats:
        if cid in skeleton:
            skeleton[cid]["status"] = "finding"
    return skeleton
