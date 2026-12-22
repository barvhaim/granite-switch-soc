import { describe, expect, it } from 'vitest'
import { caseState, needsPick, openCase, perform, ref } from './soar'

const block = (target) => ({ type: 'block_indicators', text: 'Block', automation: 'needs_approval', reasons: [], target })
const result = {
  response: {
    actions: [
      { type: 'isolate_host', text: 'Isolate the host: wks-88', automation: 'auto', reasons: [], target: { host: 'wks-88' } },
      block({ indicators: [], candidates: ['45.153.160.2', 'corp.example'] }),
    ],
  },
}

describe('the mock SOAR', () => {
  it('opens a case with auto actions queued and the rest waiting', () => {
    const kase = openCase(result, '2026-12-22T10:00:00Z')
    expect(kase.actions.map((a) => a.state)).toEqual(['queued', 'waiting'])
    expect(kase.log.map((e) => e.text)).toEqual(['The playbook took the triage’s response plan.', 'Waiting for approval: Block the attacker’s indicators'])
  })

  it('asks the analyst to pick only when no adapter chose what to block', () => {
    expect(needsPick(block({ indicators: [], candidates: ['1.2.3.4'] }))).toBe(true)
    expect(needsPick(block({ indicators: [{ type: 'ip', value: '1.2.3.4' }] }))).toBe(false)
    expect(needsPick(block({ indicators: [], candidates: [] }))).toBe(false)
  })

  it('blocks what the analyst chose, under a rule number that stays the same', () => {
    const a = block({ indicators: [], candidates: ['45.153.160.2', 'corp.example'] })
    const said = perform('ALR-1', a, { chosen: ['45.153.160.2'] })
    expect(said).toMatch(/^Added 45\.153\.160\.2 to the block list, rule FW-\d{4}\.$/)
    expect(said).not.toContain('corp.example')
    expect(perform('ALR-1', a, { chosen: ['45.153.160.2'] })).toBe(said)
    expect(ref('INC', 'ALR-1')).toBe(ref('INC', 'ALR-1'))
  })

  it('says where a case is', () => {
    expect(caseState(undefined, undefined).key).toBe('new')
    expect(caseState({ status: 'running' }, undefined).key).toBe('running')
    expect(caseState({ status: 'done', result: {} }, undefined).key).toBe('triaged')
    const kase = openCase(result)
    expect(caseState({ status: 'done' }, kase).key).toBe('acting')
    kase.actions[0].state = 'done'
    expect(caseState({ status: 'done' }, kase)).toEqual({ key: 'waiting', label: '1 waiting for approval' })
    kase.actions[1].state = 'rejected'
    expect(caseState({ status: 'done' }, kase)).toEqual({ key: 'done', label: 'Done, 1 rejected' })
  })
})
