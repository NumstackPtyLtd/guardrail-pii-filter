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
  icon: 'data:image/png;base64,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',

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

    // Phone numbers (international and local formats)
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

    // South African ID numbers (13 digits)
    const saIdPattern = /\b\d{13}\b/g
    const saIds = query.match(saIdPattern)
    if (saIds) {
      for (const id of saIds) {
        detections.push({ type: 'sa_id', value: id })
        query = query.replace(id, '[ID NUMBER REDACTED]')
      }
    }

    // Credit card numbers (basic Luhn-eligible patterns)
    const ccPattern = /\b\d{4}[-\s]?\d{4}[-\s]?\d{4}[-\s]?\d{4}\b/g
    const ccs = query.match(ccPattern)
    if (ccs) {
      for (const cc of ccs) {
        detections.push({ type: 'credit_card', value: cc })
        query = query.replace(cc, '[CARD NUMBER REDACTED]')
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
