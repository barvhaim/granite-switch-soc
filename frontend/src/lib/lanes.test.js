import { describe, expect, it } from 'vitest'
import { DIM, lanesOf } from './lanes'

const ENDPOINT = ['injection', 'technique', 'verdict', 'action', 'policy', 'note', 'note_check', 'note_facts']

describe('lanesOf', () => {
  it('puts each task in its stage, in the order the server runs them', () => {
    const lay = lanesOf(ENDPOINT)
    expect(lay.lanes.map((l) => [l.id, l.steps])).toEqual([
      ['intake', ['alert', 'injection']],
      ['enrich', ['technique']],
      ['decide', ['verdict', 'action', 'policy']],
      ['report', ['note', 'note_check', 'note_facts']],
    ])
    expect(lay.edges.map((e) => `${e.from}>${e.to}${e.across ? '↓' : ''}`)).toEqual([
      'alert>injection',
      'injection>technique↓',
      'technique>verdict↓',
      'verdict>action',
      'action>policy',
      'policy>note↓',
      'note>note_check',
      'note_check>note_facts',
    ])
  })

  it('leaves out a stage the pipeline has nothing in', () => {
    const agent = lanesOf(['injection', 'verdict', 'action', 'policy', 'note', 'note_check', 'note_facts'])
    expect(agent.lanes.map((l) => l.id)).toEqual(['intake', 'decide', 'report'])
    expect(agent.edges[1]).toEqual({ from: 'injection', to: 'verdict', across: true })
    expect(agent.height).toBe(3 * DIM.laneH)
  })

  it('widens the tasks to the room it has, within bounds', () => {
    expect(lanesOf(ENDPOINT).node).toBe(DIM.node)
    expect(lanesOf(ENDPOINT, 400).node).toBe(DIM.node)
    expect(lanesOf(ENDPOINT, 5000).node).toBe(DIM.nodeMax)
    const fit = lanesOf(ENDPOINT, 1000)
    expect(fit.width).toBeLessThanOrEqual(1000)
    expect(fit.nodes.find((n) => n.id === 'policy').x).toBe(DIM.label + DIM.pad + 2 * (fit.node + DIM.gap))
  })
})
