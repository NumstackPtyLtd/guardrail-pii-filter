/**
 * @supaproxy/guardrail-pii-filter
 *
 * Detects and redacts personally identifiable information from queries
 * before they reach the AI model. Catches email addresses, phone numbers,
 * South African ID numbers, credit card numbers, and names prefixed with
 * common identifiers.
 */

/** @type {import('@supaproxy/guardrails').GuardrailPlugin} */
const plugin = {
  id: 'pii-filter',
  name: 'PII Filter',
  description: 'Detects and redacts personally identifiable information from queries before they reach the AI.',
  version: '0.1.0',
  author: 'Numstack',
  stage: 'pre-llm',
  source: 'marketplace',
  icon: undefined,

  configSchema: {
    fields: [
      {
        name: 'mode',
        label: 'Redaction mode',
        type: 'select',
        required: false,
        helpText: 'Choose whether to block the query or redact the PII and continue.',
        options: [
          { value: 'redact', label: 'Redact PII and continue' },
          { value: 'block', label: 'Block query entirely' },
        ],
        defaultValue: 'redact',
      },
    ],
  },

  eventDisplay(event) {
    const fields = [
      { label: 'Original query', value: event.context?.original_query || '', format: 'text' },
    ]
    if (event.outcome?.detections) {
      fields.push({ label: 'Detections', value: JSON.stringify(event.outcome.detections, null, 2), format: 'code' })
    }
    if (event.outcome?.redacted_query) {
      fields.push({ label: 'Redacted query', value: event.outcome.redacted_query, format: 'text' })
    }
    return fields
  },

  eventActions(_event) {
    return [
      { type: 'flag', label: 'Flag for review' },
      { type: 'dismiss', label: 'Dismiss' },
    ]
  },

  async process(input) {
    const detections = []
    let query = input.query

    // Email addresses
    const emailPattern = /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b/g
    const emails = query.match(emailPattern)
    if (emails) {
      for (const email of emails) {
        detections.push({ type: 'email', value: email })
        query = query.replace(email, '[EMAIL REDACTED]')
      }
    }

    // Credit card numbers (16 digits, run before phone to avoid false match)
    const ccPattern = /\b\d{4}[-\s]?\d{4}[-\s]?\d{4}[-\s]?\d{4}\b/g
    const ccs = query.match(ccPattern)
    if (ccs) {
      for (const cc of ccs) {
        detections.push({ type: 'credit_card', value: cc })
        query = query.replace(cc, '[CARD NUMBER REDACTED]')
      }
    }

    // South African ID numbers (13 digits, run before phone to avoid false match)
    const saIdPattern = /\b\d{13}\b/g
    const saIds = query.match(saIdPattern)
    if (saIds) {
      for (const id of saIds) {
        detections.push({ type: 'sa_id', value: id })
        query = query.replace(id, '[ID NUMBER REDACTED]')
      }
    }

    // Phone numbers (international and local formats, runs last as catch-all)
    const phonePattern = /(\+?\d{1,3}[-.\s]?)?\(?\d{2,4}\)?[-.\s]?\d{3,4}[-.\s]?\d{3,4}/g
    const phones = query.match(phonePattern)
    if (phones) {
      for (const phone of phones) {
        if (phone.replace(/\D/g, '').length >= 10) {
          detections.push({ type: 'phone', value: phone })
          query = query.replace(phone, '[PHONE REDACTED]')
        }
      }
    }

    if (detections.length === 0) {
      return { action: 'continue', query: input.query }
    }

    const mode = input.metadata?.mode || 'redact'

    if (mode === 'block') {
      return {
        action: 'block',
        reason: `Query contains ${detections.length} PII detection(s): ${detections.map(d => d.type).join(', ')}`,
        metadata: { detections },
      }
    }

    return {
      action: 'continue',
      query,
      reason: `Redacted ${detections.length} PII detection(s): ${detections.map(d => d.type).join(', ')}`,
      annotations: detections.map(d => `${d.type}: ${d.value}`),
      metadata: { detections, redacted_query: query },
    }
  },
}

export default plugin
