import { useEffect, useMemo, useState } from 'react'
import {
  Button,
  DataTableSkeleton,
  InlineNotification,
  ProgressBar,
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
} from '@carbon/react'
import { PlayFilledAlt, StopFilledAlt } from '@carbon/icons-react'
import { listAlerts } from '../api/soc'
import { useStore } from '../lib/store'
import { Link } from '../lib/router'
import { KIND_LABEL, SEVERITIES, adapterName, ago, attackUrl, plural, sentenceCase, span, tacticUrl } from '../lib/format'
import { stepsOf, summarizeRun, usageOf } from '../lib/triage'
import { SCENARIOS, SCENARIO_GROUPS } from '../lib/scenarios'
import { matrixOf } from '../lib/attack'
import { Facet, tally } from './Playbooks'
import { SeverityTag } from './AlertPage'
import { Outcome } from './Outcome'

// The open alerts, as IBM Security lists records: filters down the left, a data table with its
// search in the toolbar. Above it, the alerts built to show one thing each; below it, what the
// adapters found, on the ATT&CK matrix. Each row opens the alert's triage, and the whole queue
// can be triaged at once, two alerts at a time, with each row saying where its run is.

const TRIAGE = ['open', 'triaged']
const TRIAGE_NAME = { open: 'Not triaged', triaged: 'Triaged' }
const TOGETHER = 2

const entityOf = (entity = {}) =>
  entity.host || entity.mailbox || entity.external_contact || entity.agent || entity.feed || entity.user || ''

function Scenarios({ byId }) {
  return (
    <section className="soc-scenarios" aria-labelledby="soc-scenarios-title">
      <h2 className="soc-section-head" id="soc-scenarios-title">
        Where to start
      </h2>
      <div className="soc-scenarios__groups">
        {SCENARIO_GROUPS.map((g) => (
          <div key={g.id} className="soc-scenarios__group">
            <h3 className="soc-scenarios__title">{g.title}</h3>
            <p className="soc-scenarios__lede">{g.lede}</p>
            <ul className="soc-scenarios__list">
              {SCENARIOS.filter((s) => s.group === g.id).map((s) => {
                const a = byId[s.id]
                return (
                  <li key={s.id} className="soc-scenario">
                    <Link to={`/alerts/${s.id}`} className="soc-scenario__link">
                      {s.title}
                    </Link>
                    <span className="soc-scenario__meta">
                      {s.id}
                      {a && `, ${sentenceCase(KIND_LABEL[a.kind])}`}
                      {s.pair && (
                        <>
                          {', and '}
                          <Link to={`/alerts/${s.pair}`} className="soc-scenario__pair">
                            {s.pair}
                          </Link>
                          {' to compare'}
                        </>
                      )}
                    </span>
                    <span className="soc-scenario__by">{s.adapters.map(adapterName).join(', ')}</span>
                  </li>
                )
              })}
            </ul>
          </div>
        ))}
      </div>
    </section>
  )
}

// The techniques the session's runs named, under their tactics in kill-chain order.
function Matrix({ runs }) {
  const { columns, unknown, count } = useMemo(() => matrixOf(runs), [runs])
  return (
    <section className="soc-matrix" aria-labelledby="soc-matrix-title">
      <div className="soc-matrix__head">
        <h2 className="soc-section-head" id="soc-matrix-title">
          On the ATT&CK matrix
        </h2>
        <p className="soc-matrix__lede">
          {count
            ? `${plural(count, 'technique', 'techniques')} named across this session’s triage: MITRE ATT&CK Short on endpoint commands, ATT&CK Techniques and Sentence Link on threat reports. Each opens on attack.mitre.org.`
            : 'Empty until a triage names a technique. MITRE ATT&CK Short names one for an endpoint alert’s commands; ATT&CK Techniques and Sentence Link name a threat report’s.'}
        </p>
      </div>
      <div className="soc-matrix__scroll" tabIndex={0} role="region" aria-label="ATT&CK matrix, scrolls sideways">
        <ol
          className="soc-matrix__grid"
          style={{
            gridTemplateColumns: columns.map((c) => (c.techniques.length ? 'minmax(9.5rem, 1.5fr)' : 'minmax(6.5rem, 1fr)')).join(' '),
          }}
        >
          {columns.map((c) => (
            <li key={c.id} className={`soc-matrix__tactic${c.techniques.length ? '' : ' soc-matrix__tactic--empty'}`}>
              <a className="soc-matrix__tactic-name" href={tacticUrl(c.id)} target="_blank" rel="noreferrer">
                {c.name}
              </a>
              <span className="soc-matrix__count">{c.techniques.length || ''}</span>
              <ul className="soc-matrix__cells">
                {c.techniques.map((t) => (
                  <li key={t.id} className={`soc-matrix__cell${t.alerts.length > 1 ? ' soc-matrix__cell--many' : ''}`}>
                    <a href={attackUrl(t.id)} target="_blank" rel="noreferrer" className="soc-matrix__technique">
                      <span className="soc-matrix__id">{t.id}</span>
                      <span>{t.name}</span>
                    </a>
                    <span className="soc-matrix__alerts">
                      {t.alerts.map((a) => (
                        <Link key={a.id} to={`/alerts/${a.id}`} title={`${a.title}, by ${a.by.join(' and ')}`}>
                          {a.id}
                        </Link>
                      ))}
                    </span>
                  </li>
                ))}
              </ul>
            </li>
          ))}
        </ol>
      </div>
      {unknown.length > 0 && (
        <p className="soc-matrix__unknown">
          Named but not in ATT&CK v15.1, so worth checking:{' '}
          {unknown.map((t, i) => (
            <span key={t.id}>
              {i > 0 && ', '}
              <code>{t.id}</code> in {t.alerts.map((a) => a.id).join(' and ')}
            </span>
          ))}
          .
        </p>
      )}
    </section>
  )
}

// After a whole-queue run, what it found, in the words an analyst would brief it.
function batchSummary(batch, all, runs) {
  const done = batch.ids.map((id) => ({ alert: all.find((a) => a.id === id), run: runs[id] })).filter((x) => x.run?.result)
  const malicious = done.filter((x) => x.run.result.verdict?.key === 'malicious' && x.alert?.kind !== 'intel').length
  const injected = done.filter((x) => x.run.result.injection?.injected).length
  const held = done.filter((x) => x.run.result.policy && x.run.result.policy.complies !== 'Yes').length
  const parts = [
    plural(malicious, 'malicious verdict', 'malicious verdicts'),
    plural(injected, 'alert with planted instructions', 'alerts with planted instructions'),
    plural(held, 'next action the policy holds back', 'next actions the policy holds back'),
  ]
  const took = (batch.finished ?? Date.now()) - batch.started
  return {
    title: batch.stopped ? `Stopped after ${plural(done.length, 'alert', 'alerts')}` : `Triaged ${plural(done.length, 'alert', 'alerts')} in ${span(took)}`,
    subtitle: `${parts.slice(0, -1).join(', ')} and ${parts.at(-1)}.${batch.failed ? ` ${plural(batch.failed, 'alert', 'alerts')} didn’t finish.` : ''}`,
  }
}

export default function Queue() {
  const { runs, config, batch, triageAll, stopBatch } = useStore()
  const [data, setData] = useState(null)
  const [error, setError] = useState(null)
  const [query, setQuery] = useState('')
  const [severities, setSeverities] = useState([])
  const [kinds, setKinds] = useState([])
  const [triage, setTriage] = useState([])
  const [shut, setShut] = useState(null)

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
  const byId = useMemo(() => Object.fromEntries(all.map((a) => [a.id, a])), [all])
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
  const usage = all.reduce(
    (sum, a) => {
      const u = usageOf(runs[a.id])
      return { adapter: sum.adapter + u.adapter, took: sum.took + u.took }
    },
    { adapter: 0, took: 0 },
  )
  const left = all.filter((a) => !runs[a.id]?.result && runs[a.id]?.status !== 'running').map((a) => a.id)
  const going = batch?.running
  const summaryOf = (a) => {
    const run = runs[a.id]
    if (run?.status !== 'running' || !config) return null
    return summarizeRun(run, stepsOf(run, config.triage.pipelines[a.kind] ?? [], config.triage.steps), a.kind)
  }
  const shown = batch && !going && shut !== batch.started ? batchSummary(batch, all, runs) : null

  return (
    <div className="workspace queue">
      <header className="page-head">
        <div className="page-head__text">
          <h1 className="page-head__title">Alert queue</h1>
          <p className="page-head__lede">
            Each alert is triaged by one Granite model, switching adapters step by step: checking the alert data for
            injected instructions, naming the ATT&CK technique, deciding the verdict, holding the action to SOC policy,
            and checking the base model’s case note.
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
              <dt>Triaged</dt>
              <dd>
                {triaged} of {all.length}
              </dd>
            </div>
            {usage.adapter > 0 && (
              <div>
                <dt>Adapter calls</dt>
                <dd>{usage.adapter}</dd>
              </div>
            )}
            {usage.took > 0 && (
              <div>
                <dt>Model time</dt>
                <dd>{span(usage.took)}</dd>
              </div>
            )}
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
      {data && <Scenarios byId={byId} />}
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
              <TableToolbar aria-label="Search and triage">
                <TableToolbarContent>
                  <TableToolbarSearch
                    persistent
                    labelText="Search the alerts"
                    placeholder="Search by alert, host, user or rule"
                    value={query}
                    onChange={(event) => setQuery(event?.target?.value ?? '')}
                  />
                  {going ? (
                    <Button kind="secondary" renderIcon={StopFilledAlt} onClick={stopBatch}>
                      Stop
                    </Button>
                  ) : (
                    <Button
                      kind="primary"
                      renderIcon={PlayFilledAlt}
                      disabled={!config?.model_enabled || !left.length}
                      onClick={() => triageAll(left, { together: TOGETHER })}
                    >
                      {left.length === all.length ? 'Triage the queue' : left.length ? `Triage the other ${left.length}` : 'All triaged'}
                    </Button>
                  )}
                </TableToolbarContent>
              </TableToolbar>
              {going && (
                <div className="queue__progress">
                  <ProgressBar
                    size="small"
                    label={`Triaging the queue, ${TOGETHER} alerts at a time`}
                    helperText={`${batch.done} of ${plural(batch.ids.length, 'alert', 'alerts')} done`}
                    value={batch.done}
                    max={batch.ids.length}
                  />
                </div>
              )}
              {shown && (
                <InlineNotification
                  className="queue__summary"
                  kind={batch.stopped || batch.failed ? 'warning' : 'success'}
                  lowContrast
                  title={shown.title}
                  subtitle={shown.subtitle}
                  onClose={() => setShut(batch.started)}
                />
              )}
              {items.length > 0 && (
                <Table size="lg" aria-label="Alerts">
                  <TableHead>
                    <TableRow>
                      <TableHeader>Alert</TableHeader>
                      <TableHeader>Severity</TableHeader>
                      <TableHeader className="queue__wide">Entity</TableHeader>
                      <TableHeader className="queue__wide">Seen</TableHeader>
                      <TableHeader className="queue__triage">Triage</TableHeader>
                    </TableRow>
                  </TableHead>
                  <TableBody>
                    {items.map((a) => (
                      <TableRow key={a.id} className={`index__row${runs[a.id]?.status === 'running' ? ' queue__row--running' : ''}`}>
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
                          <Outcome
                            run={runs[a.id]}
                            kind={a.kind}
                            summary={summaryOf(a)}
                            queued={going && batch.ids.includes(a.id)}
                          />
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
      {data && <Matrix runs={runs} />}
    </div>
  )
}

