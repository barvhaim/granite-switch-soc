import { Tag } from '@carbon/react'
import { Link } from '../lib/router'
import { ACTION_LABEL } from '../lib/soar'

// What a response playbook gets from a triage: the observables, each marked as the attacker's
// or not, and the response plan, each action marked auto or needs approval with the reasons.
// The backend (app/soar.py) decides them; the mock SOAR (Soar.jsx) carries them out.

export { ACTION_LABEL }

export function target(a) {
  const t = a.target || {}
  if (a.type === 'block_indicators') {
    if (t.indicators?.length) return t.indicators.map((i) => i.value).join(', ')
    if (t.candidates?.length) return `none chosen; ${t.candidates.length} found`
    return 'none'
  }
  if (a.type === 'hunt') return (t.indicators || []).join(', ') || 'none'
  if (a.type === 'open_change') return [t.cve, t.due && `due ${t.due}`].filter(Boolean).join(', ')
  if (a.type === 'purge_email') return t.sender
  return t.host || t.user || t.team || t.agent || ''
}

// Where an action is in the mock SOAR, as a tag.
export const STATE_TAG = {
  queued: { type: 'blue', label: 'Running' },
  running: { type: 'blue', label: 'Running' },
  done: { type: 'green', label: 'Done' },
  waiting: { type: 'purple', label: 'Waiting for approval' },
  rejected: { type: 'cool-gray', label: 'Rejected' },
}

// The plan on the alert page: once the SOAR has the case, each action as far as it got there.
export function ResponsePlan({ actions, kase, caseId }) {
  const shown = kase?.actions ?? actions
  if (!shown?.length) return null
  const waiting = kase?.actions.filter((a) => a.state === 'waiting').length ?? 0
  return (
    <section className="soc-plan" aria-label="The response in the SOAR">
      <div className="soc-plan__head">
        <h3 className="soc-plan__title">The response in the SOAR</h3>
        {caseId && (
          <Link className="soc-plan__open" to={`/soar/${encodeURIComponent(caseId)}`}>
            {waiting ? `Approve ${waiting === 1 ? 'it' : 'them'} in the SOAR` : 'Open the case'}
          </Link>
        )}
      </div>
      <ol className="soc-plan__list">
        {shown.map((a) => {
          const tag = kase
            ? STATE_TAG[a.state]
            : a.automation === 'auto'
              ? { type: 'green', label: 'Auto' }
              : { type: 'purple', label: 'Needs approval' }
          const on = a.chosen?.join(', ') || target(a)
          return (
            <li key={a.type} className="soc-plan__item">
              <span className="soc-plan__what">
                {ACTION_LABEL[a.type] || a.type}
                {on && <code className="soc-plan__target">{on}</code>}
              </span>
              <Tag size="sm" type={tag.type} className="soc-plan__tag">
                {tag.label}
              </Tag>
              {a.state === 'done' && a.result ? (
                <span className="soc-plan__why">
                  {a.tool}: {a.result}
                </span>
              ) : (
                a.reasons?.length > 0 && a.state !== 'rejected' && <span className="soc-plan__why">{a.reasons.join(' ')}</span>
              )}
            </li>
          )
        })}
      </ol>
    </section>
  )
}

const GROUPS = [
  { flag: true, label: 'The attacker’s', tag: 'red' },
  { flag: false, label: 'Not the attacker’s', tag: 'cool-gray' },
  { flag: null, label: 'Not decided', tag: 'outline' },
]

export function ObservableList({ result }) {
  const items = result?.observables || result?.items || []
  if (!items.length) return null
  const regex = result.method === 'regex'
  return (
    <section className="soc-obs" aria-label="Observables">
      <h3 className="soc-plan__title">Observables</h3>
      {regex && (
        <p className="soc-obs__note">
          IOC Extraction isn’t on this endpoint, so these are pattern matches and none is marked the attacker’s.
        </p>
      )}
      <dl className="soc-obs__groups">
        {GROUPS.map((g) => {
          const these = items.filter((o) => o.ioc === g.flag)
          if (!these.length) return null
          return (
            <div key={String(g.flag)} className="soc-obs__group">
              <dt>{g.label}</dt>
              <dd>
                {these.map((o) => (
                  <Tag key={o.value} size="sm" type={g.tag} className="soc-obs__item" title={o.type}>
                    <span className="soc-obs__type">{o.type}</span> {o.value}
                  </Tag>
                ))}
              </dd>
            </div>
          )
        })}
      </dl>
    </section>
  )
}
