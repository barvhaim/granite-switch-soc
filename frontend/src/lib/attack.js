// What the queue's triage runs found, on the ATT&CK enterprise matrix: each technique an adapter
// named, under each of its tactics, with the alerts it was named in and by which adapter.
import { adapterName } from './format'

// The tactics in kill-chain order, as the ATT&CK matrix lays them out (v15).
export const TACTICS = [
  ['TA0043', 'Reconnaissance'],
  ['TA0042', 'Resource Development'],
  ['TA0001', 'Initial Access'],
  ['TA0002', 'Execution'],
  ['TA0003', 'Persistence'],
  ['TA0004', 'Privilege Escalation'],
  ['TA0005', 'Defense Evasion'],
  ['TA0006', 'Credential Access'],
  ['TA0007', 'Discovery'],
  ['TA0008', 'Lateral Movement'],
  ['TA0009', 'Collection'],
  ['TA0011', 'Command and Control'],
  ['TA0010', 'Exfiltration'],
  ['TA0040', 'Impact'],
].map(([id, name]) => ({ id, name }))

// The techniques a finished step named, with the adapter that named them.
function named(e) {
  const o = e.output
  if (e.step === 'technique') return [[o.technique, 'mitre_attack_short']]
  if (e.step === 'techniques') return (o.techniques ?? []).map((t) => [t, 'attack_techniques'])
  if (e.step === 'sentences') return (o.sentences ?? []).flatMap((s) => (s.techniques ?? []).map((t) => [t, 'sent_link']))
  return []
}

// { columns: [{ ...tactic, techniques: [{ id, name, alerts: [{ id, title, by }] }] }], unknown, count }
// Only an alert's own run counts, not a replay of it kept beside it.
export function matrixOf(runs) {
  const found = new Map()
  const unknown = new Map()
  for (const [key, run] of Object.entries(runs ?? {})) {
    if (run?.alert && run.alert.id !== key) continue
    const alert = run?.alert ?? { id: key, title: key }
    for (const e of run?.events ?? []) {
      if (e.type !== 'step' || e.status !== 'completed' || !e.output) continue
      for (const [t, adapter] of named(e)) {
        if (!t?.id) continue
        const into = t.known ? found : unknown
        const entry = into.get(t.id) ?? { id: t.id, name: t.name, tactics: t.tactics ?? [], alerts: new Map() }
        const seen = entry.alerts.get(alert.id) ?? { id: alert.id, title: alert.title, by: new Set() }
        seen.by.add(adapterName(adapter))
        entry.alerts.set(alert.id, seen)
        into.set(t.id, entry)
      }
    }
  }
  const plain = (entry) => ({
    id: entry.id,
    name: entry.name,
    alerts: [...entry.alerts.values()].map((a) => ({ id: a.id, title: a.title, by: [...a.by] })),
  })
  const columns = TACTICS.map((tactic) => ({
    ...tactic,
    techniques: [...found.values()]
      .filter((t) => t.tactics.some((x) => x.id === tactic.id))
      .map(plain)
      .sort((a, b) => b.alerts.length - a.alerts.length || a.id.localeCompare(b.id)),
  }))
  return { columns, unknown: [...unknown.values()].map(plain), count: found.size }
}
