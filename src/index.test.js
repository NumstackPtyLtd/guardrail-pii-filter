import { describe, it, expect } from 'vitest'
import plugin from './index.js'

describe('PII Filter Plugin', () => {
  describe('plugin metadata', () => {
    it('has id "pii-filter"', () => {
      expect(plugin.id).toBe('pii-filter')
    })

    it('has stage "pre-llm"', () => {
      expect(plugin.stage).toBe('pre-llm')
    })

    it('has a process function', () => {
      expect(typeof plugin.process).toBe('function')
    })
  })

  describe('clean input', () => {
    it('returns action "continue" with unchanged query when no PII is present', async () => {
      const input = { query: 'What is the weather today?', metadata: {} }
      const result = await plugin.process(input)
      expect(result.action).toBe('continue')
      expect(result.query).toBe('What is the weather today?')
      expect(result.reason).toBeUndefined()
    })
  })

  describe('email detection', () => {
    it('detects and redacts an email address in redact mode', async () => {
      const input = { query: 'Contact me at john@example.com please', metadata: { mode: 'redact' } }
      const result = await plugin.process(input)
      expect(result.action).toBe('continue')
      expect(result.query).toBe('Contact me at [EMAIL REDACTED] please')
      expect(result.metadata.detections).toEqual(
        expect.arrayContaining([expect.objectContaining({ type: 'email', value: 'john@example.com' })])
      )
    })

    it('detects multiple email addresses', async () => {
      const input = { query: 'Send to a@b.com and c@d.org', metadata: { mode: 'redact' } }
      const result = await plugin.process(input)
      expect(result.query).toBe('Send to [EMAIL REDACTED] and [EMAIL REDACTED]')
      const emailDetections = result.metadata.detections.filter(d => d.type === 'email')
      expect(emailDetections).toHaveLength(2)
    })
  })

  describe('phone detection', () => {
    it('detects a South African phone number', async () => {
      const input = { query: 'Call me on 082 555 1234', metadata: { mode: 'redact' } }
      const result = await plugin.process(input)
      expect(result.action).toBe('continue')
      expect(result.query).toContain('[PHONE REDACTED]')
      expect(result.metadata.detections).toEqual(
        expect.arrayContaining([expect.objectContaining({ type: 'phone' })])
      )
    })

    it('detects an international format phone number', async () => {
      const input = { query: 'Reach me at +27 82 555 1234', metadata: { mode: 'redact' } }
      const result = await plugin.process(input)
      expect(result.query).toContain('[PHONE REDACTED]')
    })
  })

  describe('SA ID detection', () => {
    it('detects a 13-digit South African ID number', async () => {
      const input = { query: 'My ID is 9001015009087', metadata: { mode: 'redact' } }
      const result = await plugin.process(input)
      expect(result.action).toBe('continue')
      expect(result.query).toBe('My ID is [ID NUMBER REDACTED]')
      expect(result.metadata.detections).toEqual(
        expect.arrayContaining([expect.objectContaining({ type: 'sa_id', value: '9001015009087' })])
      )
    })
  })

  describe('credit card detection', () => {
    it('detects a credit card number with spaces', async () => {
      const input = { query: 'My card is 4111 1111 1111 1111', metadata: { mode: 'redact' } }
      const result = await plugin.process(input)
      expect(result.action).toBe('continue')
      expect(result.query).toBe('My card is [CARD NUMBER REDACTED]')
      expect(result.metadata.detections).toEqual(
        expect.arrayContaining([expect.objectContaining({ type: 'credit_card' })])
      )
    })

    it('detects a credit card number with dashes', async () => {
      const input = { query: 'Card: 5500-0000-0000-0004', metadata: { mode: 'redact' } }
      const result = await plugin.process(input)
      expect(result.query).toBe('Card: [CARD NUMBER REDACTED]')
    })

    it('detects a credit card number without separators', async () => {
      const input = { query: 'Card: 4111111111111111', metadata: { mode: 'redact' } }
      const result = await plugin.process(input)
      expect(result.query).toBe('Card: [CARD NUMBER REDACTED]')
    })
  })

  describe('redact mode', () => {
    it('returns action "continue" with modified query and annotations', async () => {
      const input = { query: 'Email me at test@test.com', metadata: { mode: 'redact' } }
      const result = await plugin.process(input)
      expect(result.action).toBe('continue')
      expect(result.query).not.toBe(input.query)
      expect(result.reason).toContain('Redacted')
      expect(result.annotations).toBeDefined()
      expect(result.annotations.length).toBeGreaterThan(0)
    })

    it('defaults to redact mode when mode is not specified', async () => {
      const input = { query: 'Email me at test@test.com', metadata: {} }
      const result = await plugin.process(input)
      expect(result.action).toBe('continue')
      expect(result.query).toContain('[EMAIL REDACTED]')
    })

    it('defaults to redact mode when metadata is undefined', async () => {
      const input = { query: 'Email me at test@test.com' }
      const result = await plugin.process(input)
      expect(result.action).toBe('continue')
      expect(result.query).toContain('[EMAIL REDACTED]')
    })
  })

  describe('block mode', () => {
    it('returns action "block" with a reason message', async () => {
      const input = { query: 'My email is user@example.com', metadata: { mode: 'block' } }
      const result = await plugin.process(input)
      expect(result.action).toBe('block')
      expect(result.reason).toContain('PII detection')
      expect(result.query).toBeUndefined()
      expect(result.metadata.detections).toBeDefined()
    })

    it('includes detection count in block reason', async () => {
      const input = { query: 'Email user@example.com card 4111 1111 1111 1111', metadata: { mode: 'block' } }
      const result = await plugin.process(input)
      expect(result.action).toBe('block')
      expect(result.reason).toContain('2 PII detection(s)')
    })
  })

  describe('multiple detections', () => {
    it('detects multiple PII types in a single query', async () => {
      const input = {
        query: 'My email is foo@bar.com, phone is 082 555 1234, and ID is 9001015009087',
        metadata: { mode: 'redact' },
      }
      const result = await plugin.process(input)
      expect(result.action).toBe('continue')
      expect(result.query).toContain('[EMAIL REDACTED]')
      expect(result.query).toContain('[PHONE REDACTED]')
      expect(result.query).toContain('[ID NUMBER REDACTED]')

      const types = result.metadata.detections.map(d => d.type)
      expect(types).toContain('email')
      expect(types).toContain('phone')
      expect(types).toContain('sa_id')
    })

    it('reports all detection types in the reason string', async () => {
      const input = {
        query: 'Email foo@bar.com card 4111 1111 1111 1111',
        metadata: { mode: 'redact' },
      }
      const result = await plugin.process(input)
      expect(result.reason).toContain('email')
      expect(result.reason).toContain('credit_card')
    })
  })
})
