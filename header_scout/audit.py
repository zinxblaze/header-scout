"""HTTP fetching and conservative response-header checks."""

from __future__ import annotations

import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from typing import Mapping

USER_AGENT = "header-scout/1.0 (+https://github.com/zinxblaze/header-scout)"


class HeaderScoutError(ValueError):
    """Raised when a target URL or HTTP request is invalid."""


@dataclass
class RedirectRecorder(urllib.request.HTTPRedirectHandler):
    hops: list[dict]

    def __init__(self) -> None:
        super().__init__()
        self.hops = []
        self.max_redirections = 10
        self.max_repeats = 3

    def redirect_request(self, request, response, code, message, headers, new_url):
        self.hops.append({
            "status": int(code),
            "from": request.full_url,
            "to": new_url,
        })
        return super().redirect_request(request, response, code, message, headers, new_url)


def validate_url(value: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise HeaderScoutError("Provide an HTTP or HTTPS URL.")
    candidate = value.strip()
    if "://" not in candidate:
        candidate = "https://" + candidate
    try:
        parsed = urllib.parse.urlsplit(candidate)
    except ValueError as exc:
        raise HeaderScoutError("Malformed URL.") from exc
    if parsed.scheme.lower() not in {"http", "https"}:
        raise HeaderScoutError("Only http:// and https:// URLs are supported.")
    if not parsed.hostname:
        raise HeaderScoutError("The URL must include a hostname.")
    if parsed.username is not None or parsed.password is not None:
        raise HeaderScoutError("URLs containing usernames or passwords are not accepted.")
    try:
        _ = parsed.port
    except ValueError as exc:
        raise HeaderScoutError(f"Invalid port in URL: {exc}.") from exc
    if parsed.fragment:
        parsed = parsed._replace(fragment="")
        candidate = urllib.parse.urlunsplit(parsed)
    return candidate


def _get_header(headers: Mapping[str, str], name: str) -> str | None:
    for key, value in headers.items():
        if key.lower() == name.lower():
            return str(value).strip()
    return None


def _finding(severity: str, code: str, header: str, message: str) -> dict:
    return {"severity": severity, "code": code, "header": header, "message": message}


def audit_headers(status: int, final_url: str, headers: Mapping[str, str]) -> list[dict]:
    findings: list[dict] = []
    parsed = urllib.parse.urlsplit(final_url)
    content_type = (_get_header(headers, "Content-Type") or "").lower()
    is_html = content_type.partition(";")[0].strip() in {"text/html", "application/xhtml+xml"}

    if status >= 400:
        findings.append(_finding("warning", "http-error", "HTTP status", f"The final response returned HTTP {status}."))
    else:
        findings.append(_finding("pass", "http-status", "HTTP status", f"The final response returned HTTP {status}."))

    if parsed.scheme.lower() == "https":
        hsts = _get_header(headers, "Strict-Transport-Security")
        if not hsts:
            findings.append(_finding("warning", "missing-hsts", "Strict-Transport-Security", "No HSTS policy was returned over HTTPS."))
        elif not _valid_hsts(hsts):
            findings.append(_finding("warning", "weak-hsts", "Strict-Transport-Security", "The HSTS value is missing a positive max-age."))
        else:
            findings.append(_finding("pass", "hsts-present", "Strict-Transport-Security", "An HSTS policy with a positive max-age is present."))
    else:
        findings.append(_finding("info", "hsts-skipped", "Strict-Transport-Security", "HSTS is only honored when delivered over HTTPS; this final URL uses HTTP."))

    xcto = _get_header(headers, "X-Content-Type-Options")
    if xcto and xcto.lower() == "nosniff":
        findings.append(_finding("pass", "nosniff-present", "X-Content-Type-Options", "MIME type sniffing is disabled with nosniff."))
    else:
        findings.append(_finding("warning", "missing-nosniff", "X-Content-Type-Options", "Set X-Content-Type-Options: nosniff and serve accurate Content-Type values."))

    csp = _get_header(headers, "Content-Security-Policy")
    if is_html:
        if csp:
            findings.append(_finding("pass", "csp-present", "Content-Security-Policy", "An enforcing Content Security Policy is present; its directives still need review."))
        else:
            report_only = _get_header(headers, "Content-Security-Policy-Report-Only")
            suffix = " A report-only policy does not enforce restrictions." if report_only else ""
            findings.append(_finding("warning", "missing-csp", "Content-Security-Policy", "No enforcing Content Security Policy was returned for this HTML response." + suffix))

        xfo = _get_header(headers, "X-Frame-Options")
        has_frame_ancestors = False
        for directive in (csp or "").lower().split(";"):
            tokens = directive.split()
            if tokens and tokens[0] == "frame-ancestors":
                # Browsers use the first occurrence of a directive.
                has_frame_ancestors = len(tokens) > 1 and "*" not in tokens[1:]
                break
        if has_frame_ancestors or (xfo and xfo.upper() in {"DENY", "SAMEORIGIN"}):
            findings.append(_finding("pass", "frame-protection-present", "Frame protection", "CSP frame-ancestors or a recognized X-Frame-Options value is present."))
        else:
            findings.append(_finding("warning", "missing-frame-protection", "Frame protection", "No scoped CSP frame-ancestors source list or recognized X-Frame-Options value was found."))
    else:
        findings.append(_finding("info", "html-controls-skipped", "CSP / frame protection", "HTML-specific checks were skipped because the response Content-Type is not HTML."))

    referrer = _get_header(headers, "Referrer-Policy")
    if referrer:
        findings.append(_finding("pass", "referrer-policy-present", "Referrer-Policy", f"A referrer policy is present: {referrer}."))
    else:
        findings.append(_finding("info", "missing-referrer-policy", "Referrer-Policy", "No explicit Referrer-Policy was returned. Consider choosing a policy that fits the site."))

    permissions = _get_header(headers, "Permissions-Policy")
    if permissions:
        findings.append(_finding("pass", "permissions-policy-present", "Permissions-Policy", "A Permissions-Policy header is present; review its directives for the site's needs."))
    else:
        findings.append(_finding("info", "missing-permissions-policy", "Permissions-Policy", "No Permissions-Policy was returned. This is informational; only disable browser features the site does not need."))

    server = _get_header(headers, "Server")
    if server:
        findings.append(_finding("info", "server-header", "Server", f"The response discloses a Server header: {server}. This is context, not a vulnerability by itself."))
    return findings


def _valid_hsts(value: str) -> bool:
    age = None
    for directive in value.split(";"):
        key, separator, raw = directive.strip().partition("=")
        if key.strip().lower() != "max-age":
            continue
        if age is not None or not separator:
            return False
        age = raw.strip()
        if len(age) >= 2 and age.startswith('"') and age.endswith('"'):
            age = age[1:-1]
    return bool(age and age.isascii() and age.isdecimal() and age.strip("0"))


def inspect_url(url: str, timeout: float = 8.0) -> dict:
    if not 1 <= timeout <= 30:
        raise HeaderScoutError("Timeout must be between 1 and 30 seconds.")
    target = validate_url(url)
    recorder = RedirectRecorder()
    opener = urllib.request.build_opener(recorder)
    request = urllib.request.Request(
        target,
        headers={
            "User-Agent": USER_AGENT,
            "Accept": "text/html,application/xhtml+xml,application/json;q=0.8,*/*;q=0.5",
            "Range": "bytes=0-0",
        },
        method="GET",
    )
    response = None
    try:
        try:
            response = opener.open(request, timeout=timeout)
            status = int(response.status)
            final_url = response.geturl()
            headers = dict(response.headers.items())
        except urllib.error.HTTPError as error:
            status = int(error.code)
            final_url = error.geturl()
            headers = dict(error.headers.items()) if error.headers else {}
            response = error
        finally:
            if response is not None:
                response.close()
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        reason = getattr(exc, "reason", exc)
        raise HeaderScoutError(f"Request failed: {reason}") from exc

    findings = audit_headers(status, final_url, headers)
    return {
        "requestedUrl": target,
        "finalUrl": final_url,
        "status": status,
        "redirects": recorder.hops,
        "headers": {key: value for key, value in headers.items()},
        "findings": findings,
        "warnings": sum(item["severity"] == "warning" for item in findings),
        "passes": sum(item["severity"] == "pass" for item in findings),
    }
