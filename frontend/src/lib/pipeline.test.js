import { describe, expect, it } from 'vitest'
import { FLOW, pipelineOf } from './pipeline'

const ENDPOINT = ['injection', 'technique', 'verdict', 'action', 'policy', 'note', 'note_check', 'note_facts']

describe('pipelineOf', () => {
  it('lays the steps out in one row, in the order the server runs them', () => {
    const lay = pipelineOf(ENDPOINT, 1000)
    expect(lay.nodes.map((n) => n.row)).toEqual([0, 0, 0, 0, 0, 0, 0, 0])
    expect(lay.edges.map((e) => `${e.from}>${e.to}`)).toEqual([
      'injection>technique',
      'technique>verdict',
      'verdict>action',
      'action>policy',
      'policy>note',
      'note>note_check',
      'note_check>note_facts',
    ])
    expect(lay.edges.some((e) => e.across)).toBe(false)
    expect(lay.width).toBeLessThanOrEqual(1000)
  })

  it('wraps onto balanced rows when the row doesn’t fit', () => {
    const lay = pipelineOf(ENDPOINT, 420)
    expect(lay.nodes.map((n) => n.row)).toEqual([0, 0, 0, 1, 1, 1, 2, 2])
    expect(lay.edges.filter((e) => e.across).map((e) => e.to)).toEqual(['action', 'note_check'])
    expect(lay.height).toBe(2 * FLOW.pad + 3 * FLOW.nodeH + 2 * FLOW.rowGap)
  })

  it('widens the steps to the room it has, within bounds', () => {
    expect(pipelineOf(ENDPOINT).node).toBe(FLOW.node)
    expect(pipelineOf(ENDPOINT, 5000).node).toBe(FLOW.nodeMax)
    expect(pipelineOf(ENDPOINT, 100).node).toBe(FLOW.nodeMin)
  })
})
