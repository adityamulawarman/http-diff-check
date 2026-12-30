# http-diff-check

[![CI](https://github.com/adityamulawarman/http-diff-check/actions/workflows/ci.yml/badge.svg)](https://github.com/adityamulawarman/http-diff-check/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

Free, zero-dependency Python CLI to check whether a URL supports `ETag` / `HTTP 304 Not Modified` conditional caching and measure its HTML noise ratio (scripts, styles, SVGs, comments, relative timestamps, CSRF nonces, and tracking query params) before setting up automated monitoring.

## Install

```bash
pip install git+https://github.com/adityamulawarman/http-diff-check.git
```

Or run from a local clone:
```bash
git clone https://github.com/adityamulawarman/http-diff-check.git
cd http-diff-check
pip install -e .
```

## Usage

```bash
http-diff-check https://example.com
```

Example output (captured from `https://example.com`):
```text
[OK] https://example.com
  HTTP status:        200 (conditional re-check: 304)
  Supports ETag/304:  YES (304) | ETag=- | Last-Modified=Thu, 24 Dec 2026 19:13:32 GMT
  Payload size:       577 B raw -> 171 B clean text
  HTML noise ratio:   70.4% (2 noise tags, 0 comments)
  Dynamic triggers:   0 timestamps, 0 nonces/tokens, 0 tracking params
  False-alarm risk:   MEDIUM
```

JSON output for scripts and CI:
```bash
http-diff-check https://example.com --json
```

## Schedule Automated Monitoring (`--schedule-apify`)

To print a ready-to-use Apify Schedule JSON, cURL trigger, and Hosted MCP URL pre-filled with your URLs:

```bash
http-diff-check https://example.com --schedule-apify
```

Companion Apify Actor: [Batch HTTP Website Change Monitor & Noise-Filtered Diff](https://apify.com/aditya.mulawarman/batch-http-change-monitor) ($1.50 / 1,000 valid HTTP 2xx/304 checks in 128 MB RAM; Apify's $5 free monthly credit covers roughly 3,300 checks; errors, outages, and `{}` demo cost $0).

## What It Checks

- Conditional GET (`ETag` / `Last-Modified` -> `304 Not Modified`) via a 2-step HTTP probe.
- HTML noise ratio (`1 - cleanTextBytes / rawHtmlBytes`) after stripping `<script>`, `<style>`, `<noscript>`, `<svg>`, `<iframe>`, `<template>`, and HTML comments.
- Dynamic false-alarm triggers: relative/ISO timestamps, `csrf_token`/`nonce`/`request_id`/`cf-ray` tokens, and `utm_*`/`fbclid`/`gclid` tracking params.
- SSRF guard: blocks non-HTTP schemes and private/loopback/link-local/metadata IPs by default (`--allow-private` is strictly for local testing).

## License

MIT © Aditya Mulawarman
