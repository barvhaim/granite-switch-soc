// @vitest-environment jsdom
import { describe, expect, it } from 'vitest'
import { render, screen } from '@testing-library/react'
import TriageTrace, { triageFlow } from './TriageTrace'
import { alertContext } from './Ask'
import { stepsOf } from '../lib/triage'

// The side panel beside an alert: the one model's switch, lit by the running step, and the
// steps as the run reports them.

const meta = {
  injection: { adapters: ['tool_output_injection'] },
  verdict: { adapters: ['decision'] },
  note: { adapters: [] },
}
const plan = ['injection', 'verdict', 'note']
const alert = { id: 'ALR-1', kind: 'endpoint', title: 'LSASS dump', source: 'EDR', severity: 'critical', summary: 'x' }

describe('the triage side panel', () => {
  it('shows the running step’s adapter on and each finished step’s finding', () => {
    const run = {
      status: 'running',
      events: [
        { type: 'step', step: 'injection', status: 'completed', duration_ms: 310, output: { injected: true, probability: 0.97 } },
        { type: 'step', step: 'verdict', status: 'running', seen: 0 },
      ],
    }
    render(<TriageTrace run={run} steps={stepsOf(run, plan, meta)} alert={alert} modelRepo="barha/granite-switch-4.1-8b-security-v2" onPick={() => {}} onOpenMap={() => {}} />)
    expect(screen.getByText('On now: Decision')).toBeTruthy()
    expect(screen.getByText('Injection found, 97%')).toBeTruthy()
    expect(screen.getByText('Deciding the verdict…')).toBeTruthy()
    expect(screen.getByText(/One model \(4\.1 8B Security V2\)/)).toBeTruthy()
  })

  it('before a run, lists what will run and switches nothing on', () => {
    render(<TriageTrace run={undefined} steps={stepsOf(undefined, plan, meta)} alert={alert} modelRepo="" onPick={() => {}} onOpenMap={() => {}} />)
    expect(screen.getByText('How a triage runs')).toBeTruthy()
    expect(screen.getByText('Base model, no adapter')).toBeTruthy()
    expect(screen.queryByText(/On now/)).toBeNull()
  })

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
