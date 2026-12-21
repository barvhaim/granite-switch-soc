import { describe, expect, it } from 'vitest'
import { foldSteps } from './store.jsx'
import { ago, attackUrl, verdictLabel } from './format.js'

describe('foldSteps', () => {
  it('keeps pipeline order, seeds each step with its adapters and folds updates', () => {
    const meta = { injection: { adapters: ['tool_output_injection'] }, verdict: { adapters: ['decision'] } }
    const steps = foldSteps(
      [
        { type: 'step', step: 'verdict', status: 'running', adapters: ['decision'] },
        { type: 'step', step: 'injection', status: 'completed', output: { injected: false } },
        { type: 'result' },
      ],
      ['injection', 'verdict'],
      meta,
    )
    expect(steps.map((s) => [s.step, s.status])).toEqual([
      ['injection', 'completed'],
      ['verdict', 'running'],
    ])
    expect(steps[0].adapters).toEqual(['tool_output_injection'])
  })

  it('shows pending steps before anything runs', () => {
    const steps = foldSteps([], ['note'], { note: { adapters: [] } })
    expect(steps).toEqual([{ step: 'note', status: 'pending', adapters: [] }])
  })
})

describe('format', () => {
  it('words times, links and verdicts', () => {
    const now = Date.parse('2026-12-21T10:00:00Z')
    expect(ago('2026-12-21T09:30:00Z', now)).toBe('30 min ago')
    expect(ago('2026-12-21T05:00:00Z', now)).toBe('5 h ago')
    expect(attackUrl('T1003.001')).toBe('https://attack.mitre.org/techniques/T1003/001/')
    expect(verdictLabel('intel', 'malicious')).toBe('Relevant')
    expect(verdictLabel('endpoint', 'benign')).toBe('Benign')
  })
})
