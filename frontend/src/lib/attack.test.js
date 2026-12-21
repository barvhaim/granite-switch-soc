import { describe, expect, it } from 'vitest'
import { TACTICS, matrixOf } from './attack'
import { usageOf } from './triage'
import { SCENARIOS, SCENARIO_GROUPS, scenarioOf } from './scenarios'
import { span } from './format'
import alerts from '../../../backend/app/data/alerts.json'

const lsass = { id: 'T1003.001', name: 'OS Credential Dumping: LSASS Memory', known: true, tactics: [{ id: 'TA0006' }] }
const task = { id: 'T1053', name: 'Scheduled Task/Job', known: true, tactics: [{ id: 'TA0002' }, { id: 'TA0003' }] }
const done = (step, output, duration_ms = 100) => ({ type: 'step', step, status: 'completed', output, duration_ms })

describe('matrixOf', () => {
  const runs = {
    'ALR-1': { alert: { id: 'ALR-1', title: 'One' }, events: [done('technique', { technique: lsass })] },
    'ALR-2': {
      alert: { id: 'ALR-2', title: 'Report' },
      events: [
        done('techniques', { techniques: [task, { id: 'T9999', name: null, known: false, tactics: [] }] }),
        done('sentences', { sentences: [{ techniques: [lsass] }, { techniques: [] }] }),
      ],
    },
    // A replay of ALR-1, kept beside it, doesn't count twice.
    'ALR-1:without-injection': { alert: { id: 'ALR-1', title: 'One' }, events: [done('technique', { technique: task })] },
  }
  const { columns, unknown, count } = matrixOf(runs)
  const at = (id) => columns.find((c) => c.id === id).techniques

  it('lays the tactics out in kill-chain order', () => {
    expect(columns.map((c) => c.id)).toEqual(TACTICS.map((t) => t.id))
    expect(columns[0].name).toBe('Reconnaissance')
    expect(columns.at(-1).name).toBe('Impact')
  })

  it('puts each technique under every tactic it serves, with the alerts and adapters that named it', () => {
    expect(count).toBe(2)
    expect(at('TA0006')).toEqual([
      {
        id: 'T1003.001',
        name: 'OS Credential Dumping: LSASS Memory',
        alerts: [
          { id: 'ALR-1', title: 'One', by: ['MITRE ATT&CK Short'] },
          { id: 'ALR-2', title: 'Report', by: ['Sentence Link'] },
        ],
      },
    ])
    expect(at('TA0002').map((t) => t.id)).toEqual(['T1053'])
    expect(at('TA0003').map((t) => t.id)).toEqual(['T1053'])
    expect(at('TA0002')[0].alerts.map((a) => a.id)).toEqual(['ALR-2'])
  })

  it('keeps ids that aren’t in ATT&CK apart, to be checked', () => {
    expect(unknown.map((t) => t.id)).toEqual(['T9999'])
  })
})

describe('usageOf', () => {
  it('counts a call per sentence the gate reads and the link names, and Correction only when it ran', () => {
    const run = {
      events: [
        done('injection', { injected: false }, 500),
        done('sentences', { sentences: [{}, {}, {}], gate_calls: 3, link_calls: 1 }, 900),
        done('note', { note: 'x' }, 2000),
        done('note_facts', { incorrect: true, correction_trace: {} }, 600),
        { type: 'step', step: 'verdict', status: 'skipped' },
      ],
    }
    expect(usageOf(run)).toEqual({ adapter: 1 + 4 + 2, base: 1, took: 4000 })
  })
})

describe('scenarios', () => {
  const ids = new Set(alerts.alerts.map((a) => a.id))

  it('each opens an alert in the sample queue, in a group that exists', () => {
    for (const s of SCENARIOS) {
      expect(ids.has(s.id)).toBe(true)
      if (s.pair) expect(ids.has(s.pair)).toBe(true)
      expect(SCENARIO_GROUPS.some((g) => g.id === s.group)).toBe(true)
    }
  })

  it('finds a pair’s scenario from either alert', () => {
    expect(scenarioOf('ALR-24055')?.id).toBe('ALR-24059')
    expect(scenarioOf('ALR-00000')).toBeNull()
  })
})

describe('span', () => {
  it('says a wait as a person would', () => {
    expect(span(48_200)).toBe('48 s')
    expect(span(130_000)).toBe('2 min 10 s')
    expect(span(120_000)).toBe('2 min')
  })
})
