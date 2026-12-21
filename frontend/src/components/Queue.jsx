import { useEffect, useMemo, useState } from 'react'
import {
  DataTableSkeleton,
  InlineLoading,
  InlineNotification,
  Table,
  TableBody,
  TableCell,
  TableContainer,
  TableHead,
  TableHeader,
  TableRow,
  TableToolbar,
  TableToolbarContent,
  TableToolbarSearch,
  Tag,
} from '@carbon/react'
import { listAlerts } from '../api/soc'
import { useStore } from '../lib/store'
import { Link } from '../lib/router'
import { KIND_LABEL, SEVERITIES, ago, plural, sentenceCase, verdictLabel } from '../lib/format'
import { shortAction } from '../lib/triage'
import { Facet, tally } from './Playbooks'
import { SeverityTag } from './AlertPage'
import { VERDICT_TAG } from './Findings'

// The open alerts, as IBM Security lists records, and as the playbooks are listed: filters
// down the left, a data table with its search in the toolbar. Each row opens the alert's
// triage; once one has run, the row says what it decided.

const TRIAGE = ['open', 'triaged']
const TRIAGE_NAME = { open: 'Not triaged', triaged: 'Triaged' }

const entityOf = (entity = {}) =>
  entity.host || entity.mailbox || entity.external_contact || entity.agent || entity.feed || entity.user || ''

function Outcome({ run, kind }) {
  if (!run) return <span className="queue__quiet">Not triaged</span>
  if (run.status === 'running') return <InlineLoading description="Triaging…" />
  if (run.status === 'error') return <span className="queue__failed">Didn’t finish</span>
  const r = run.result
  if (!r) return <span className="queue__quiet">Stopped</span>
  const key = r.verdict?.key
  return (
    <span className="queue__outcome">
      {key && (
        <Tag type={kind === 'intel' ? (key === 'benign' ? 'green' : 'purple') : (VERDICT_TAG[key] ?? 'gray')} size="sm">
          {verdictLabel(kind, key)}
        </Tag>
      )}
      {!key && r.action && <span>{shortAction(r.action.choice.option)}</span>}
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

export default function Queue() {
  const { runs, config } = useStore()
  const [data, setData] = useState(null)
  const [error, setError] = useState(null)
  const [query, setQuery] = useState('')
  const [severities, setSeverities] = useState([])
  const [kinds, setKinds] = useState([])
  const [triage, setTriage] = useState([])

  useEffect(() => {
    listAlerts().then(setData, (e) => setError(e.message))
  }, [])

  const all = useMemo(
    () =>
      (data?.items ?? [])
        .map((a) => ({ ...a, triage: runs[a.id]?.result ? 'triaged' : 'open' }))
        .sort((a, b) => SEVERITIES.indexOf(a.severity) - SEVERITIES.indexOf(b.severity) || Date.parse(b.time) - Date.parse(a.time)),
    [data, runs],
  )
  const toggle = (list, set) => (value) => set(list.includes(value) ? list.filter((v) => v !== value) : [...list, value])
  const words = query.trim().toLowerCase()
  const items = all.filter(
    (a) =>
      (!severities.length || severities.includes(a.severity)) &&
      (!kinds.length || kinds.includes(a.kind)) &&
      (!triage.length || triage.includes(a.triage)) &&
      (!words || `${a.id} ${a.title} ${a.source} ${a.rule} ${entityOf(a.entity)}`.toLowerCase().includes(words)),
  )
  const counts = tally(all, 'severity')
  const triaged = all.filter((a) => a.triage === 'triaged').length

  return (
    <div className="workspace queue">
      <header className="page-head">
        <div className="page-head__text">
          <h1 className="page-head__title">Alert queue</h1>
          <p className="page-head__lede">
            Open an alert to triage it. Each step is one call to the same Granite model with a different adapter
            switched on, from spotting injected instructions to writing the case note.
            {data?.organization && ` Sample data for ${data.organization.charAt(0).toLowerCase()}${data.organization.slice(1)}`}
          </p>
        </div>
        {data && (
          <dl className="page-head__facts">
            <div>
              <dt>Open</dt>
              <dd>{all.length}</dd>
            </div>
            <div>
              <dt>Critical</dt>
              <dd>{counts.critical ?? 0}</dd>
            </div>
            <div>
              <dt>Triaged this session</dt>
              <dd>{triaged}</dd>
            </div>
          </dl>
        )}
      </header>
      {config && !config.model_enabled && (
        <InlineNotification
          kind="warning"
          lowContrast
          hideCloseButton
          title="No model is set up here yet"
          subtitle="Set ENDPOINT_URL and MODEL_REPO on the server to triage. The alerts can still be read."
        />
      )}
      <div className="playbooks__layout">
        <aside className="playbooks__facets" aria-label="Filters">
          <Facet
            legend="Severity"
            options={SEVERITIES.filter((s) => counts[s])}
            counts={counts}
            chosen={severities}
            onToggle={toggle(severities, setSeverities)}
            label={(s) => s[0].toUpperCase() + s.slice(1)}
          />
          <Facet
            legend="Kind"
            options={Object.keys(KIND_LABEL).filter((k) => all.some((a) => a.kind === k))}
            counts={tally(all, 'kind')}
            chosen={kinds}
            onToggle={toggle(kinds, setKinds)}
            label={(k) => KIND_LABEL[k]}
          />
          <Facet
            legend="Triage"
            options={TRIAGE}
            counts={tally(all, 'triage')}
            chosen={triage}
            onToggle={toggle(triage, setTriage)}
            label={(t) => TRIAGE_NAME[t]}
          />
        </aside>
        <section className="playbooks__main" aria-label="Alerts">
          {error && (
            <InlineNotification
              kind="error"
              lowContrast
              title="The queue didn’t load"
              subtitle={`${error}. Reload the page to try again.`}
            />
          )}
          {!data && !error && <DataTableSkeleton columnCount={5} rowCount={8} showHeader={false} />}
          {data && (
            <TableContainer
              title={items.length ? plural(items.length, 'alert', 'alerts') : 'No alert matches'}
              description={items.length ? 'Most severe first, then newest.' : 'Try fewer words or clear a filter.'}
            >
              <TableToolbar aria-label="Search">
                <TableToolbarContent>
                  <TableToolbarSearch
                    persistent
                    labelText="Search the alerts"
                    placeholder="Search by alert, host, user or rule"
                    value={query}
                    onChange={(event) => setQuery(event?.target?.value ?? '')}
                  />
                </TableToolbarContent>
              </TableToolbar>
              {items.length > 0 && (
                <Table size="lg" aria-label="Alerts">
                  <TableHead>
                    <TableRow>
                      <TableHeader>Alert</TableHeader>
                      <TableHeader>Severity</TableHeader>
                      <TableHeader className="queue__wide">Entity</TableHeader>
                      <TableHeader className="queue__wide">Seen</TableHeader>
                      <TableHeader>Triage</TableHeader>
                    </TableRow>
                  </TableHead>
                  <TableBody>
                    {items.map((a) => (
                      <TableRow key={a.id} className="index__row">
                        <TableCell className="index__cell">
                          <Link to={`/alerts/${a.id}`} className="index__link">
                            {a.title}
                          </Link>
                          <span className="index__sections">
                            {a.id}, {sentenceCase(KIND_LABEL[a.kind])} from {a.source}
                          </span>
                        </TableCell>
                        <TableCell>
                          <SeverityTag severity={a.severity} />
                        </TableCell>
                        <TableCell className="queue__wide queue__entity">
                          <code>{entityOf(a.entity)}</code>
                        </TableCell>
                        <TableCell className="queue__wide index__updated">
                          <time dateTime={a.time}>{ago(a.time)}</time>
                        </TableCell>
                        <TableCell className="queue__triage">
                          <Outcome run={runs[a.id]} kind={a.kind} />
                        </TableCell>
                      </TableRow>
                    ))}
                  </TableBody>
                </Table>
              )}
            </TableContainer>
          )}
        </section>
      </div>
    </div>
  )
}
