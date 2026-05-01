#!/usr/bin/env python3
"""Dependency-free domain health radar: DNS, TLS, HTTP, and reports."""
from __future__ import annotations

import argparse
import datetime as dt
import html
import http.client
import json
import socket
import ssl
import sys
import time
from pathlib import Path
from urllib.parse import urlparse


def utc_now() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc)


def timestamp() -> str:
    return utc_now().strftime("%Y%m%d-%H%M%S")


def elapsed_ms(start: float) -> int:
    return int((time.perf_counter() - start) * 1000)


def status_from_findings(findings: list[dict]) -> str:
    statuses = {finding["status"] for finding in findings}
    if "critical" in statuses:
        return "critical"
    if "warning" in statuses:
        return "warning"
    return "healthy"


def score_from_findings(findings: list[dict]) -> int:
    score = 0
    for finding in findings:
        if finding["status"] == "critical":
            score += 25
        elif finding["status"] == "warning":
            score += 10
    return min(score, 100)


def check_dns(domain: str, timeout: float) -> dict:
    socket.setdefaulttimeout(timeout)
    start = time.perf_counter()
    try:
        infos = socket.getaddrinfo(domain, None)
        addresses = sorted({info[4][0] for info in infos})
        return {
            "check": "dns",
            "status": "healthy",
            "message": ", ".join(addresses[:6]),
            "latency_ms": elapsed_ms(start),
            "addresses": addresses,
        }
    except Exception as exc:  # noqa: BLE001 - CLI report should capture failures
        return {
            "check": "dns",
            "status": "critical",
            "message": f"DNS failed: {exc}",
        }


def check_tls(domain: str, warn_days: int, critical_days: int, timeout: float) -> dict:
    start = time.perf_counter()
    try:
        context = ssl.create_default_context()
        with socket.create_connection((domain, 443), timeout=timeout) as sock:
            with context.wrap_socket(sock, server_hostname=domain) as wrapped:
                cert = wrapped.getpeercert()
        not_after = cert.get("notAfter")
        expiry = dt.datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(
            tzinfo=dt.timezone.utc
        )
        days_left = (expiry - utc_now()).days
        if days_left <= critical_days:
            status = "critical"
        elif days_left <= warn_days:
            status = "warning"
        else:
            status = "healthy"
        return {
            "check": "tls",
            "status": status,
            "message": f"certificate expires in {days_left} days",
            "latency_ms": elapsed_ms(start),
            "expires_at": expiry.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "days_left": days_left,
        }
    except Exception as exc:  # noqa: BLE001
        return {
            "check": "tls",
            "status": "critical",
            "message": f"TLS check failed: {exc}",
        }


def check_http(url: str, expected_status: list[int], timeout: float) -> dict:
    parsed = urlparse(url)
    if parsed.scheme not in {"http", "https"}:
        return {
            "check": "http",
            "status": "critical",
            "message": f"Unsupported URL scheme: {parsed.scheme}",
        }
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    path = parsed.path or "/"
    if parsed.query:
        path += "?" + parsed.query
    start = time.perf_counter()
    try:
        if parsed.scheme == "https":
            conn = http.client.HTTPSConnection(parsed.hostname, port, timeout=timeout)
        else:
            conn = http.client.HTTPConnection(parsed.hostname, port, timeout=timeout)
        conn.request("GET", path, headers={"User-Agent": "domain-pulse-radar/1.0"})
        response = conn.getresponse()
        response.read(512)
        latency = elapsed_ms(start)
        status = "healthy" if response.status in expected_status else "critical"
        message = f"HTTP {response.status} in {latency}ms"
        if response.getheader("Location"):
            message += f" -> {response.getheader('Location')}"
        return {
            "check": "http",
            "status": status,
            "message": message,
            "latency_ms": latency,
            "code": response.status,
            "location": response.getheader("Location"),
        }
    except Exception as exc:  # noqa: BLE001
        return {
            "check": "http",
            "status": "critical",
            "message": f"HTTP failed: {exc}",
        }


def check_domain(item: dict) -> dict:
    domain = item["domain"]
    url = item.get("url", f"https://{domain}")
    timeout = float(item.get("timeout", 5))
    findings = [
        check_dns(domain, timeout),
        check_tls(domain, int(item.get("warn_cert_days", 30)), int(item.get("critical_cert_days", 7)), timeout),
        check_http(url, list(item.get("expected_status", [200])), timeout),
    ]
    return {
        "name": item.get("name", domain),
        "domain": domain,
        "url": url,
        "status": status_from_findings(findings),
        "risk": score_from_findings(findings),
        "findings": findings,
    }


def build_report(config: dict) -> dict:
    domains = [check_domain(item) for item in config.get("domains", [])]
    return {
        "project": config.get("project", "Domain Pulse Radar"),
        "checked_at": utc_now().strftime("%Y-%m-%dT%H:%M:%SZ"),
        "status": status_from_findings(domains),
        "risk": score_from_findings(domains),
        "domains": domains,
    }


def render_markdown(report: dict) -> str:
    lines = [
        f"# Domain Pulse Report: {report['project']}",
        "",
        f"- Checked at: `{report['checked_at']}`",
        f"- Status: **{report['status']}**",
        f"- Risk: **{report['risk']}/100**",
        "",
        "## Domains",
        "",
    ]
    for domain in report["domains"]:
        lines.extend(
            [
                f"### {domain['name']} — `{domain['domain']}`",
                "",
                f"- URL: `{domain['url']}`",
                f"- Status: **{domain['status']}**",
                f"- Risk: **{domain['risk']}/100**",
                "",
            ]
        )
        for finding in domain["findings"]:
            lines.append(
                f"- **{finding['status']}** `{finding['check']}` — {finding['message']}"
            )
        lines.append("")
    return "\n".join(lines).strip() + "\n"


def render_dashboard(report: dict) -> str:
    cards = []
    for domain in report["domains"]:
        findings = "".join(
            f"<li><strong>{html.escape(f['status'])}</strong> "
            f"<code>{html.escape(f['check'])}</code> — {html.escape(f['message'])}</li>"
            for f in domain["findings"]
        )
        cards.append(
            f"""
            <section class=\"card {html.escape(domain['status'])}\">
              <div class=\"card-head\">
                <h2>{html.escape(domain['name'])}</h2>
                <span>{html.escape(domain['status'])}</span>
              </div>
              <p><a href=\"{html.escape(domain['url'])}\">{html.escape(domain['domain'])}</a></p>
              <p class=\"risk\">Risk {domain['risk']}/100</p>
              <ul>{findings}</ul>
            </section>
            """
        )
    return f"""<!doctype html>
<html lang=\"en\">
<head>
  <meta charset=\"utf-8\">
  <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">
  <title>Domain Pulse Radar</title>
  <style>
    body {{ margin: 0; font-family: Inter, system-ui, sans-serif; background: #0b1020; color: #e5e7eb; }}
    header {{ padding: 40px 24px; background: radial-gradient(circle at top left, #2563eb, transparent 35%), #111827; }}
    main {{ max-width: 980px; margin: 0 auto; padding: 24px; }}
    h1 {{ margin: 0 0 10px; font-size: clamp(32px, 5vw, 56px); }}
    .summary {{ display: flex; gap: 12px; flex-wrap: wrap; }}
    .pill {{ background: #1f2937; border: 1px solid #374151; border-radius: 999px; padding: 8px 14px; }}
    .card {{ margin: 18px 0; padding: 20px; border-radius: 18px; background: #111827; border: 1px solid #374151; }}
    .card-head {{ display: flex; align-items: center; justify-content: space-between; gap: 12px; }}
    .card-head h2 {{ margin: 0; }}
    .card-head span {{ border-radius: 999px; padding: 6px 12px; background: #1f2937; }}
    .healthy {{ border-color: #10b981; }}
    .warning {{ border-color: #f59e0b; }}
    .critical {{ border-color: #ef4444; }}
    a {{ color: #93c5fd; }}
    code {{ color: #bfdbfe; }}
    li {{ margin: 8px 0; }}
    .risk {{ color: #cbd5e1; }}
  </style>
</head>
<body>
  <header>
    <h1>Domain Pulse Radar</h1>
    <div class=\"summary\">
      <span class=\"pill\">Project: {html.escape(report['project'])}</span>
      <span class=\"pill\">Status: {html.escape(report['status'])}</span>
      <span class=\"pill\">Risk: {report['risk']}/100</span>
      <span class=\"pill\">Checked: {html.escape(report['checked_at'])}</span>
    </div>
  </header>
  <main>{''.join(cards)}</main>
</body>
</html>
"""


def print_summary(report: dict) -> None:
    print(f"Project: {report['project']}")
    print(f"Status: {report['status']}")
    print(f"Risk: {report['risk']}/100")
    print("")
    for domain in report["domains"]:
        compact = ", ".join(
            f"{finding['check']} {finding['status']}" for finding in domain["findings"]
        )
        print(f"- {domain['status']} {domain['domain']}: {compact}")


def save_outputs(report: dict, out_dir: Path) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)
    stamp = timestamp()
    json_path = out_dir / f"domain-pulse-{stamp}.json"
    md_path = out_dir / f"domain-pulse-{stamp}.md"
    dashboard_path = out_dir / "dashboard.html"
    json_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    md_path.write_text(render_markdown(report), encoding="utf-8")
    dashboard_path.write_text(render_dashboard(report), encoding="utf-8")
    print(f"Saved JSON: {json_path}")
    print(f"Saved Markdown: {md_path}")
    print(f"Saved dashboard: {dashboard_path}")


def main() -> int:
    parser = argparse.ArgumentParser(description="DNS/TLS/HTTP health radar for domains")
    parser.add_argument("--config", default="domains.example.json", help="JSON config file")
    parser.add_argument("--out", help="Optional output directory for reports")
    parser.add_argument("--strict", action="store_true", help="Exit non-zero if not healthy")
    args = parser.parse_args()

    config = json.loads(Path(args.config).read_text(encoding="utf-8"))
    report = build_report(config)
    print_summary(report)
    if args.out:
        save_outputs(report, Path(args.out))
    if args.strict and report["status"] != "healthy":
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
