import { Tag } from '@carbon/react'

// What a SOAR playbook gets from a triage: the observables, each marked as the attacker's or
// not, and the response plan, each action marked auto or needs approval with the reasons.
// Both the alert page and the SOAR page show them; the backend (app/soar.py) decides them.

export const ACTION_LABEL = {
  isolate_host: 'Isolate the host',
  block_indicators: 'Block the attacker’s indicators',
  purge_email: 'Purge the email from every mailbox',
  reset_credentials: 'Reset the user’s credentials',
  revoke_sessions: 'Revoke the account’s sessions',
  escalate: 'Escalate to incident response',
  investigate: 'Open an investigation task',
  close_case: 'Close the case',
  notify_reporter: 'Answer the reporter',
  notify_user: 'Warn the employee',
  notify_team: 'Alert the team',
  open_change: 'Open a patch change',
  accept_risk: 'Accept the risk',
  hunt: 'Hunt for the indicators',
  open_detection_task: 'Add detections to the backlog',
  file_report: 'File the report',
  quarantine_output: 'Quarantine the tool output',
  stop_agent_run: 'Stop the agent’s run',
}

function target(a) {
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

export function ResponsePlan({ actions, title = 'In a SOAR playbook' }) {
  if (!actions?.length) return null
  return (
    <section className="soc-plan" aria-label={title}>
      <h3 className="soc-plan__title">{title}</h3>
      <ol className="soc-plan__list">
        {actions.map((a) => (
          <li key={a.type} className="soc-plan__item">
            <span className="soc-plan__what">
              {ACTION_LABEL[a.type] || a.type}
              {target(a) && <code className="soc-plan__target">{target(a)}</code>}
            </span>
            <Tag size="sm" type={a.automation === 'auto' ? 'green' : 'purple'} className="soc-plan__tag">
              {a.automation === 'auto' ? 'Auto' : 'Needs approval'}
            </Tag>
            {a.reasons?.length > 0 && <span className="soc-plan__why">{a.reasons.join(' ')}</span>}
          </li>
        ))}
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
