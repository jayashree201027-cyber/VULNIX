"""Main scan orchestrator for VULNIX — coordinates validation, passive checks, and scoring."""

from __future__ import annotations

import time
from concurrent.futures import ThreadPoolExecutor, TimeoutError as FutureTimeoutError
from datetime import datetime, timezone
from typing import Any, Dict, List

from config import MAX_CONCURRENT_WORKERS, MAX_SCAN_DURATION_SECONDS
from vulnix.checks import (
    check_cookie_security,
    check_http_response_analysis,
    check_https_usage,
    check_predefined_ports,
    check_robots_txt,
    check_security_headers,
    check_server_disclosure_and_software,
    inspect_tls_certificate,
    make_finding,
)
from vulnix.http_client import RequestBudget, SafeHttpError, safe_fetch
from vulnix.scoring import calculate_security_score
from vulnix.validation import ValidationError, validate_target_url


class ScanExecutionError(Exception):
    """Raised when a scan cannot proceed due to invalid input or unrecoverable network errors."""


def run_security_scan(raw_url: str, check_ports: bool = False) -> Dict[str, Any]:
    """
    Execute a safe, passive-first security assessment against an authorized public URL.
    """
    started_monotonic = time.monotonic()
    scan_timestamp = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

    # Step 1: Strict URL + SSRF + DNS validation
    initial_target = validate_target_url(raw_url, resolve_dns=True)
    budget = RequestBudget()

    findings: List[Dict[str, str]] = []
    metadata: Dict[str, Any] = {
        "initial_url": initial_target.normalized_url,
        "resolved_ips": initial_target.resolved_ips,
        "requests_budget_max": budget.max_requests,
        "port_check_enabled": bool(check_ports),
    }

    # Step 2: Safe HTTP fetch with redirect validation
    http_response = None
    scan_status = "Completed"
    try:
        http_response = safe_fetch(
            initial_target.normalized_url,
            budget=budget,
            follow_redirects=True,
            verify_tls=True,
        )
    except ValidationError as exc:
        # Unsafe redirect destination detected (SSRF/DNS rebinding protection)
        raise ScanExecutionError(str(exc)) from exc
    except SafeHttpError as exc:
        if exc.error_type == "ssl_error":
            scan_status = "Completed (TLS Verification Failed)"
            tls_findings, tls_meta = inspect_tls_certificate(initial_target)
            findings.extend(tls_findings)
            metadata.update(tls_meta)
            findings.append(
                make_finding(
                    name="HTTP Response & Header Inspection",
                    severity="Medium",
                    status="ERROR",
                    category="Transport & TLS",
                    description="Retrieves HTTP headers and response metadata over a verified connection.",
                    evidence="Skipped HTTP header inspection because the TLS certificate could not be verified safely.",
                    risk="Header security posture could not be assessed until TLS certificate trust is restored.",
                    recommendation="Fix the TLS certificate error and re-run the VULNIX scan.",
                )
            )
        else:
            raise ScanExecutionError(str(exc)) from exc

    # Step 3: Run passive checks on the verified HTTP response
    if http_response is not None:
        final_target = http_response.final_target
        metadata["final_url"] = http_response.final_url
        metadata["http_status_code"] = http_response.status_code
        metadata["redirect_chain"] = http_response.redirect_chain
        metadata["response_truncated"] = http_response.truncated
        metadata["peer_ip"] = http_response.peer_ip

        # Check 1: HTTPS usage
        findings.append(check_https_usage(initial_target.normalized_url, http_response))

        # Checks 2, 3, 13, and optional limited port check run with strict concurrency & time caps
        remaining_time = max(
            3.0, MAX_SCAN_DURATION_SECONDS - (time.monotonic() - started_monotonic)
        )

        with ThreadPoolExecutor(max_workers=MAX_CONCURRENT_WORKERS) as executor:
            tls_future = executor.submit(inspect_tls_certificate, final_target)
            robots_future = executor.submit(check_robots_txt, final_target, budget)
            ports_future = (
                executor.submit(check_predefined_ports, final_target) if check_ports else None
            )

            # Fast in-memory checks on already-fetched response
            findings.extend(check_security_headers(http_response))
            sw_findings, detected_software = check_server_disclosure_and_software(http_response)
            findings.extend(sw_findings)
            metadata["detected_software"] = detected_software
            findings.append(check_cookie_security(http_response))
            findings.append(check_http_response_analysis(http_response))

            try:
                tls_findings, tls_meta = tls_future.result(timeout=remaining_time)
                findings.extend(tls_findings)
                metadata.update(tls_meta)
            except FutureTimeoutError:
                findings.append(
                    make_finding(
                        name="SSL/TLS Certificate Validity",
                        severity="Medium",
                        status="ERROR",
                        category="Transport & TLS",
                        description="Verifies TLS certificate trust chain and hostname match.",
                        evidence="TLS inspection exceeded scan time limit.",
                        risk="TLS configuration could not be verified within the allowed scan window.",
                        recommendation="Verify TLS responsiveness and retry the scan.",
                    )
                )

            try:
                robots_finding = robots_future.result(
                    timeout=max(2.0, MAX_SCAN_DURATION_SECONDS - (time.monotonic() - started_monotonic))
                )
                findings.append(robots_finding)
            except FutureTimeoutError:
                findings.append(
                    make_finding(
                        name="robots.txt Analysis",
                        severity="Informational",
                        status="ERROR",
                        category="Information Disclosure",
                        description="Passively inspects /robots.txt for exposed sensitive path hints.",
                        evidence="robots.txt check exceeded scan time limit.",
                        risk="None confirmed.",
                        recommendation="Retry scan if robots.txt verification is needed.",
                    )
                )

            if ports_future is not None:
                try:
                    port_finding, open_ports = ports_future.result(
                        timeout=max(2.0, MAX_SCAN_DURATION_SECONDS - (time.monotonic() - started_monotonic))
                    )
                    findings.append(port_finding)
                    metadata["open_predefined_ports"] = open_ports
                except FutureTimeoutError:
                    findings.append(
                        make_finding(
                            name="Predefined Common Web Ports Check",
                            severity="Informational",
                            status="ERROR",
                            category="Network Exposure",
                            description="Checks TCP reachability on predefined web ports (80, 443, 8080, 8443).",
                            evidence="Predefined port check exceeded scan time limit.",
                            risk="Port reachability unverified.",
                            recommendation="Retry scan.",
                        )
                    )

        target_for_summary = final_target
    else:
        target_for_summary = initial_target

    metadata["requests_made"] = budget.count
    duration_seconds = round(time.monotonic() - started_monotonic, 2)

    # Step 4: Deterministic security scoring
    score_summary = calculate_security_score(findings)
    metadata["score_explanation"] = score_summary["explanation"]
    metadata["score_deductions"] = score_summary["deductions"]

    return {
        "target_url": initial_target.normalized_url,
        "target_domain": target_for_summary.hostname,
        "resolved_ip": metadata.get("peer_ip") or target_for_summary.primary_ip,
        "scan_timestamp": scan_timestamp,
        "scan_status": scan_status,
        "scan_duration": duration_seconds,
        "score": score_summary["score"],
        "risk_level": score_summary["risk_level"],
        "score_summary": score_summary,
        "findings": findings,
        "metadata": metadata,
    }
