# webhook-signature-doctor

[![CI](https://github.com/funnyhcat-dotcom/webhook-signature-doctor/actions/workflows/ci.yml/badge.svg)](https://github.com/funnyhcat-dotcom/webhook-signature-doctor/actions/workflows/ci.yml)
[![runtime](https://img.shields.io/badge/runtime-node%2018%2B-brightgreen)](https://nodejs.org/)
[![license](https://img.shields.io/badge/license-MIT-blue)](LICENSE)

`webhook-signature-doctor` is a zero-dependency CLI that audits webhook signature verification configs before attackers find the replay window, weak compare, or raw-body bug.

It checks for:

- HMAC-SHA256/384/512 usage instead of weak algorithms
- signature header and secret environment variable configuration
- exact raw request body verification before JSON parsing
- constant-time signature comparison
- timestamp tolerance and replay protection
- secret rotation support
- strict-mode production basics: failure status, max body size, test vectors, owner/team, and logging policy

## Quick start

```bash
npx webhook-signature-doctor ./webhooks.json --profile strict --fail-on-warning
```

## Example config

```json
{
  "team": "payments-platform",
  "failureStatus": 401,
  "maxBodyBytes": 1048576,
  "providers": [
    {
      "name": "stripe",
      "algorithm": "hmac-sha256",
      "signatureHeader": "Stripe-Signature",
      "timestampHeader": "Stripe-Signature",
      "toleranceSeconds": 300,
      "secretEnv": "STRIPE_WEBHOOK_SECRET",
      "rawBody": true,
      "timingSafeEqual": true,
      "replayProtection": true,
      "secretRotation": true,
      "testVector": "fixture/stripe-signature.json"
    }
  ]
}
```

## CLI

```text
webhook-signature-doctor <webhooks.json> [options]

Options:
  --profile <basic|strict>       Audit profile (default: basic)
  --format <text|json|markdown>  Output format (default: text)
  --fail-on-error                Exit non-zero when errors are found
  --fail-on-warning              Exit non-zero on warnings or errors
```

## Exit codes

- `0`: audit completed and passed selected failure mode
- `1`: audit completed but failed `--fail-on-error` or `--fail-on-warning`
- `2`: invalid CLI usage or unreadable/invalid JSON
