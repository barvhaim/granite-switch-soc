import { InlineLoading, Tag } from '@carbon/react'
import { pct, verdictLabel } from '../lib/format'
import { shortAction } from '../lib/triage'
import { VERDICT_TAG } from './Findings'

// What a triage decided, as tags: the verdict with Decision's odds, and the two flags an analyst
// acts on first, injected instructions and an action the policy holds back.

export const verdictTag = (kind, key) =>
  kind === 'intel' ? (key === 'benign' ? 'green' : 'purple') : (VERDICT_TAG[key] ?? 'gray')

function cvssOf(run) {
  const e = run?.events?.findLast?.((x) => x.type === 'step' && x.step === 'cvss' && x.status === 'completed')
  return e?.output ?? null
}

export function OutcomeTags({ run, kind, odds = true }) {
  const r = run?.result
  if (!r) return null
  const key = r.verdict?.key
  const cvss = !key ? cvssOf(run) : null
  return (
    <span className="soc-outcome">
      {key && (
        <Tag type={verdictTag(kind, key)} size="sm">
          {verdictLabel(kind, key)}
          {odds && <span className="soc-outcome__odds">{pct(r.verdict.choice.probability)}</span>}
        </Tag>
      )}
      {cvss && (
        <Tag type={cvss.score >= 9 ? 'red' : cvss.score >= 7 ? 'magenta' : 'purple'} size="sm">
          CVSS {cvss.score.toFixed(1)}
        </Tag>
      )}
      {r.injection?.injected && (
        <Tag type="red" size="sm">
          Injection
        </Tag>
      )}
      {r.policy && r.policy.complies !== 'Yes' && (
        <Tag type="warm-gray" size="sm">
          {r.policy.complies === 'No' ? 'Policy breach' : 'Policy unclear'}
        </Tag>
      )}
    </span>
  )
}

// A queue row's triage cell: what's running now, or the tags and the next action under them.
export function Outcome({ run, kind, summary, queued }) {
  if (!run) return <span className="queue__quiet">{queued ? 'Queued' : 'Not triaged'}</span>
  if (run.status === 'running') return <InlineLoading className="queue__running" description={summary?.text ?? 'Triaging…'} />
  if (run.status === 'error') return <span className="queue__failed">Didn’t finish</span>
  const r = run.result
  if (!r) return <span className="queue__quiet">Stopped</span>
  return (
    <span className="queue__done">
      <OutcomeTags run={run} kind={kind} />
      {r.action && (
        <span className="queue__action" title={shortAction(r.action.choice.option)}>
          {shortAction(r.action.choice.option)}
        </span>
      )}
    </span>
  )
}
