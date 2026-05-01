# Domain Pulse Radar

Domain Pulse Radar is a tiny, dependency-free domain health monitor for people who run multiple domains, landing pages, APIs, or VPS-hosted services.

It checks the boring things that quietly break businesses:

- DNS resolution
- HTTPS certificate expiry
- HTTP response status
- redirect target
- response latency
- domain risk score
- Markdown, JSON, and static HTML reports

## Why this is interesting

Most monitoring tools check if a URL is up. Domain Pulse Radar focuses on **domain readiness**: DNS, TLS, web status, and operator-readable reports in one run.

It is useful for:

- domain portfolios
- small SaaS projects
- temp-mail/domain infrastructure
- landing page operators
- resellers managing client domains
- demo projects that need clean proof artifacts

## Quick start

```bash
python3 domain_pulse.py --config domains.example.json --out reports
```

Open the generated dashboard:

```bash
python3 -m http.server 8000 -d reports
```

Then visit:

```text
http://localhost:8000/dashboard.html
```

## Example config

```json
{
  "project": "Example Domain Watchlist",
  "domains": [
    {
      "name": "Example",
      "domain": "example.com",
      "url": "https://example.com",
      "expected_status": [200],
      "warn_cert_days": 30,
      "critical_cert_days": 7
    }
  ]
}
```

## Example output

```text
Project: Example Domain Watchlist
Status: healthy
Risk: 0/100

- healthy example.com: dns ok, tls 300+ days, http 200
```

## Reports

Each run can generate:

- `domain-pulse-*.json` — machine-readable report
- `domain-pulse-*.md` — human-readable incident-style report
- `dashboard.html` — static visual dashboard

## Cron idea

```cron
0 */6 * * * cd /opt/domain-pulse-radar && python3 domain_pulse.py --config domains.json --out reports
```

## Safety model

Domain Pulse Radar is read-only. It does not update DNS, restart services, modify servers, or change certificates. It only checks public network state and writes local reports.

## Roadmap

- Telegram alert when a domain changes state
- WHOIS expiry check where supported
- Cloudflare API integration for zone inventory
- historical trend chart
- CSV export for clients/resellers
- GitHub Pages dashboard publishing
