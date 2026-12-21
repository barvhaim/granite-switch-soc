// @vitest-environment jsdom
import { describe, expect, it } from 'vitest'
import { triageFlow } from './TriageTrace'
import { alertContext } from './Ask'
import { stepsOf } from '../lib/triage'

// The run panel's map of a triage, and the conversation an alert opens.

const meta = {
  injection: { adapters: ['tool_output_injection'] },
  verdict: { adapters: ['decision'] },
  note: { adapters: [] },
}
const plan = ['injection', 'verdict', 'note']
const alert = { id: 'ALR-1', kind: 'endpoint', title: 'LSASS dump', source: 'EDR', severity: 'critical', summary: 'x' }

describe('the triage run map', () => {
  it('maps the run left to right, each call in the one model', () => {
    const spec = triageFlow(undefined, stepsOf(undefined, plan, meta))
    expect(spec.steps.map((s) => [s.title, s.inModel])).toEqual([
      ['Tool Output Injection', true],
      ['Decision', true],
      ['Base model', true],
    ])
    expect(spec.links).toEqual([
      { from: 'injection', to: 'verdict', side: 'right' },
      { from: 'verdict', to: 'note', side: 'right' },
    ])
  })
})

describe('asking about an alert', () => {
  it('opens the conversation with the alert, for Query Rewrite to read against', () => {
    const turns = alertContext({ ...alert, entity: { host: 'FIN-WS-0142' } })
    expect(turns.map((t) => t.role)).toEqual(['user', 'assistant'])
    expect(turns[0].content).toBe('I’m triaging alert ALR-1: LSASS dump.')
    expect(turns[1].content).toContain('host: FIN-WS-0142')
  })
})
