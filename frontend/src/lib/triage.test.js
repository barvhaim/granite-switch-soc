import { describe, expect, it } from 'vitest'
import { calledAdapters, outcomeOf, positionsOf, stanceOf, stepsOf, summarizeRun } from './triage'
import { adapterName, ago, attackUrl, verdictLabel } from './format'

const meta = {
  injection: { adapters: ['tool_output_injection'] },
  verdict: { adapters: ['decision'] },
  note: { adapters: [] },
  note_facts: { adapters: ['factuality-detection', 'factuality-correction'] },
}
const plan = ['injection', 'verdict', 'note', 'note_facts']

describe('stepsOf', () => {
  it('keeps pipeline order and folds each step’s events', () => {
    const run = {
      status: 'running',
      events: [
        { type: 'step', step: 'injection', status: 'running' },
        { type: 'step', step: 'injection', status: 'completed', output: { injected: false, probability: 0.02 } },
        { type: 'step', step: 'verdict', status: 'running', seen: 5 },
      ],
    }
    const steps = stepsOf(run, plan, meta)
    expect(steps.map((s) => [s.id, s.state?.status ?? null])).toEqual([
      ['injection', 'completed'],
      ['verdict', 'running'],
      ['note', null],
      ['note_facts', null],
    ])
    expect(steps[0].title).toBe('Check the alert data for prompt injection')
    expect(stanceOf(run, steps)).toEqual({ at: 'decision', busy: true })
  })

  it('lights only the adapters a step called', () => {
    const run = {
      status: 'done',
      events: [
        { type: 'step', step: 'note', status: 'completed', output: { note: 'x' } },
        { type: 'step', step: 'note_facts', status: 'completed', output: { incorrect: false } },
      ],
    }
    const steps = stepsOf(run, plan, meta)
    expect(calledAdapters(steps[3])).toEqual(['factuality-detection'])
    const positions = positionsOf(run, steps)
    expect(positions.map((p) => [p.id, p.status])).toEqual([
      ['base', 'used'],
      ['tool_output_injection', 'idle'],
      ['decision', 'idle'],
      ['factuality-detection', 'used'],
      ['factuality-correction', 'idle'],
    ])
  })

  it('says what a run decided', () => {
    const choice = { label: 'A', option: 'Malicious', probability: 0.91 }
    const run = {
      status: 'done',
      result: { verdict: { key: 'malicious', choice } },
      events: [{ type: 'step', step: 'verdict', status: 'completed', duration_ms: 300, output: { key: 'malicious', choice } }],
    }
    const summary = summarizeRun(run, stepsOf(run, plan, meta), 'endpoint')
    expect(summary).toEqual({ tone: 'stop', text: 'Malicious, 91% by Decision, after 1 step', took: 300 })
    expect(outcomeOf('policy', { complies: 'No' })).toEqual(['stop', 'Breaks the policy'])
  })
})

describe('format', () => {
  it('words times, links, verdicts and adapters', () => {
    const now = Date.parse('2026-12-21T10:00:00Z')
    expect(ago('2026-12-21T09:30:00Z', now)).toBe('30 min ago')
    expect(ago('2026-12-21T05:00:00Z', now)).toBe('5 h ago')
    expect(attackUrl('T1003.001')).toBe('https://attack.mitre.org/techniques/T1003/001/')
    expect(verdictLabel('intel', 'malicious')).toBe('Relevant')
    expect(verdictLabel('endpoint', 'benign')).toBe('Benign')
    expect(adapterName('cve_to_cwe')).toBe('CVE to CWE')
    expect(adapterName('new_thing')).toBe('New Thing')
  })
})
