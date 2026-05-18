# @supaproxy/guardrail-pii-filter

Guardrail plugin for [SupaProxy](https://supaproxy.cloud) that detects and redacts personally identifiable information from queries before they reach the AI model.

## Detections

- Email addresses
- Phone numbers (international and local formats)
- South African ID numbers (13 digits)
- Credit card numbers

## Installation

Install from the SupaProxy Cloud marketplace, or via npm for self-hosted deployments.

```bash
pnpm add @supaproxy/guardrail-pii-filter
```

```typescript
import piiFilter from '@supaproxy/guardrail-pii-filter'
import { guardrailRegistry } from '@supaproxy/guardrails'

guardrailRegistry.register(piiFilter)
```

## Configuration

| Option | Values | Default | Description |
|--------|--------|---------|-------------|
| mode | `redact`, `block` | `redact` | Redact PII and continue, or block the query entirely |

## Licence

MIT
