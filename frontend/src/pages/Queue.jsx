import { useEffect, useMemo, useState } from 'react'
import { listAlerts } from '../lib/api.js'
import { Link, useRouter } from '../lib/router.jsx'
import { useStore } from '../lib/store.jsx'
import { KIND_LABEL, SEVERITIES, ago, verdictLabel } from '../lib/format.js'
import { Spinner } from '../components/bits.jsx'

function entityLine(entity = {}) {
  return entity.host || entity.mailbox || entity.external_contact || entity.agent || entity.feed || entity.user || ''
}

function Outcome({ run, kind }) {
  if (!run) return <span className="tone-faint">Not triaged</span>
  if (run.status === 'running') return <Spinner label="Triaging" />
  if (run.status === 'error') return <span className="tone-danger">Triage failed</span>
  if (run.status === 'stopped' && !run.result) return <span className="tone-faint">Stopped</span>
  const r = run.result
  if (!r) return <span className="tone-faint">Not triaged</span>
  const key = r.verdict?.key
  return (
    <span className="outcome">
      {key && <span className={`verdict verdict--${key}`}>{verdictLabel(kind, key)}</span>}
      {r.injection?.injected && <span className="flag">Injection</span>}
      {r.policy && r.policy.complies !== 'Yes' && <span className="flag">Policy</span>}
      {!key && r.action && <span className="outcome__action">{r.action.choice.option.split(':')[0]}</span>}
    </span>
  )
}

export default function Queue() {
  const { runs, config } = useStore()
  const { navigate } = useRouter()
  const [data, setData] = useState(null)
  const [error, setError] = useState('')
  const [kind, setKind] = useState('')

  useEffect(() => {
    listAlerts().then(setData, (e) => setError(e.message))
  }, [])

  const items = useMemo(() => (data?.items || []).filter((a) => !kind || a.kind === kind), [data, kind])
  const counts = useMemo(() => {
    const c = Object.fromEntries(SEVERITIES.map((s) => [s, 0]))
    for (const a of data?.items || []) c[a.severity] += 1
    return c
  }, [data])
  const kinds = useMemo(() => [...new Set((data?.items || []).map((a) => a.kind))], [data])
  const triaged = (data?.items || []).filter((a) => runs[a.id]?.result).length

  if (error) return <p className="page-error">The queue didn’t load: {error}</p>
  if (!data) return <Spinner label="Loading the queue" />

  return (
    <div className="queue">
      <header className="page-head">
        <h1>Alert queue</h1>
        <p className="page-head__line">
          {data.items.length} open alerts:{' '}
          {SEVERITIES.filter((s) => counts[s]).map((s, i, all) => (
            <span key={s}>
              <span className={`sev-text sev-${s}`}>
                {counts[s]} {s}
              </span>
              {i < all.length - 1 ? ', ' : '. '}
            </span>
          ))}
          {triaged ? `${triaged} triaged this session.` : 'Open one to triage it.'}
        </p>
        {config && !config.model_enabled && (
          <p className="banner">
            No model is configured, so triage can’t run. Set ENDPOINT_URL and MODEL_REPO on the server.
          </p>
        )}
      </header>

      <div className="filters" role="group" aria-label="Filter by kind">
        <button type="button" className={!kind ? 'chip is-on' : 'chip'} onClick={() => setKind('')}>
          All
        </button>
        {kinds.map((k) => (
          <button key={k} type="button" className={kind === k ? 'chip is-on' : 'chip'} onClick={() => setKind(k)}>
            {KIND_LABEL[k]}
          </button>
        ))}
      </div>

      <table className="alerts">
        <thead>
          <tr>
            <th scope="col">Severity</th>
            <th scope="col">Alert</th>
            <th scope="col" className="hide-sm">Kind</th>
            <th scope="col" className="hide-sm">Entity</th>
            <th scope="col" className="hide-sm">Seen</th>
            <th scope="col">Triage</th>
          </tr>
        </thead>
        <tbody>
          {items.map((a) => (
            <tr key={a.id} className={`sev-row sev-${a.severity}`} onClick={() => navigate(`/alerts/${a.id}`)}>
              <td>
                <span className={`sev sev-${a.severity}`}>{a.severity}</span>
              </td>
              <td>
                <Link to={`/alerts/${a.id}`} className="alerts__title" onClick={(e) => e.stopPropagation()}>
                  {a.title}
                </Link>
                <span className="alerts__id">{a.id} from {a.source}</span>
              </td>
              <td className="hide-sm">{KIND_LABEL[a.kind]}</td>
              <td className="hide-sm alerts__entity">{entityLine(a.entity)}</td>
              <td className="hide-sm alerts__time">
                <time dateTime={a.time}>{ago(a.time)}</time>
              </td>
              <td>
                <Outcome run={runs[a.id]} kind={a.kind} />
              </td>
            </tr>
          ))}
        </tbody>
      </table>
      {data.organization && <p className="footnote">Sample data for {data.organization.charAt(0).toLowerCase() + data.organization.slice(1)}</p>}
    </div>
  )
}
