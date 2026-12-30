# http-diff-check

Free, zero-dependency Python CLI to check whether a URL supports **`ETag` / `HTTP 304 Not Modified`** conditional caching and measure its **HTML noise ratio** (scripts, styles, SVGs, comments, relative timestamps, CSRF nonces, and tracking query params) before setting up automated website change monitoring.

## Install

```bash
pip install git+https://github.com/adityamulawarman/http-diff-check.git
```

Or run locally:
```bash
git clone https://github.com/adityamulawarman/http-diff-check.git
cd http-diff-check
pip install -e .
```

## Quick Start

```bash
http-diff-check https://example.com
```

JSON output for CI / scripts:
```bash
http-diff-check https://example.com --json
```

### Generate a Ready-to-Schedule Cloud Monitor (`--schedule-apify`)

When you want automated daily/hourly monitoring with **noise-filtered DOM diff**, **deterministic price-change detection**, **Hold-1-Run outage protection**, and **single-digest Slack/Discord/JSON webhooks** in **128 MB RAM** (no browser bloat):

```bash
http-diff-check https://example.com --schedule-apify
```

This prints:
- Ready-to-paste **Apify Schedule JSON**
- **cURL** trigger command
- **Hosted MCP URL** (`https://mcp.apify.com?tools=aditya.mulawarman/batch-http-change-monitor`)

👉 Live Apify Actor: **[Batch HTTP Website Change Monitor & Noise-Filtered Diff](https://apify.com/aditya.mulawarman/batch-http-change-monitor)** (`$1.50 / 1,000` valid checks; `$5` free monthly credit ≈ ~3,300 page checks; errors/outages/demo = `$0`).

## What It Checks

- **Conditional GET (`ETag` / `Last-Modified` → `304 Not Modified`)** support via a 2-step HTTP probe.
- **HTML Noise Ratio** (`1 - cleanTextBytes / rawHtmlBytes`) after stripping `<script>`, `<style>`, `<noscript>`, `<svg>`, `<iframe>`, `<template>`, and HTML comments.
- **False-Alarm Triggers**: relative/ISO timestamps, `csrf_token`/`nonce`/`request_id`/`cf-ray` tokens, and `utm_*`/`fbclid`/`gclid` tracking params.
- **Built-in SSRF Guard**: blocks non-HTTP schemes and private/loopback/link-local/metadata IPs by default (override `--allow-private` strictly for local dev).

## License

MIT © Aditya Mulawarman
