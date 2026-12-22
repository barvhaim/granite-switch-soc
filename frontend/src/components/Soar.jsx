import { useEffect, useMemo, useRef, useState } from 'react'
import { Button, Checkbox, InlineLoading, InlineNotification } from '@carbon/react'
import { ArrowLeft, CheckmarkFilled, InProgress, Misuse, PauseOutlineFilled } from '@carbon/icons-react'
import { getAlert, listAlerts } from '../api/soc'
import { useStore } from '../lib/store'
import { Link } from '../lib/router'
import { KIND_LABEL, SEVERITIES, adapterName, ms, plural } from '../lib/format'
import { shortAction, stepsOf, summarizeRun, usageOf } from '../lib/triage'
import { caseState, needsPick } from '../lib/soar'
import { SeverityTag } from './AlertPage'
import { OutcomeTags } from './Outcome'
import { ACTION_LABEL, ObservableList, target } from './Response'

// A mock SOAR. Its cases are the queue's alerts and the tools it acts on are simulated
// (lib/soar.js), but each case's triage is the real one: the Granite Switch adapters decide the
// verdict, the next action and what to block, and the response plan says which actions may run
// on their own. Those run as the triage ends; the rest wait here for the analyst.

// The case log's clock, to the second: a playbook's actions are seconds apart.
const stamp = (iso) => `${new Date(iso).toLocaleTimeString('en-GB', { timeZone: 'UTC', hour12: false })} UTC`

const ICON = {
  queued: InProgress,
  running: InProgress,
  done: CheckmarkFilled,
  waiting: PauseOutlineFilled,
  rejected: Misuse,
}

function Pick({ action, onApprove, onReject }) {
  const [chosen, setChosen] = useState([])
  const candidates = action.target.candidates
  const toggle = (value, on) => setChosen((c) => (on ? [...c, value] : c.filter((v) => v !== value)))
  return (
    <fieldset className="soar-pick">
      <legend className="soar-pick__legend">
        No adapter chose what to block, so these are pattern matches. Choose the attacker’s.
      </legend>
      <div className="soar-pick__items">
        {candidates.map((value) => (
          <Checkbox
            key={value}
            id={`pick-${value}`}
            labelText={<code>{value}</code>}
            checked={chosen.includes(value)}
            onChange={(_, { checked }) => toggle(value, checked)}
          />
        ))}
      </div>
      <div className="soar-action__buttons">
        <Button size="sm" disabled={!chosen.length} onClick={() => onApprove(chosen)}>
          {chosen.length ? `Block ${plural(chosen.length, 'indicator', 'indicators')}` : 'Block'}
        </Button>
        <Button size="sm" kind="ghost" onClick={onReject}>
          Block nothing
        </Button>
      </div>
    </fieldset>
  )
}

function Action({ action, onApprove, onReject }) {
  const Icon = ICON[action.state]
  const pick = action.state === 'waiting' && needsPick(action)
  const shown = action.chosen ? action.chosen.join(', ') : pick ? '' : target(action)
  return (
    <li className="soar-action" data-state={action.state}>
      <Icon size={20} className="soar-action__icon" aria-hidden="true" />
      <div className="soar-action__body">
        <p className="soar-action__what">
          {ACTION_LABEL[action.type] || action.type}
          {shown && <code className="soar-action__target">{shown}</code>}
        </p>
        {action.state === 'done' && (
          <p className="soar-action__note">
            <strong>{action.tool}</strong> {action.result}{' '}
            <span className="soar-action__by">
              {action.by === 'analyst' ? 'Approved by you' : 'Ran on its own'} at {stamp(action.at)}
            </span>
          </p>
        )}
        {(action.state === 'queued' || action.state === 'running') && (
          <InlineLoading className="soar-action__busy" description="Running" />
        )}
        {action.state === 'rejected' && <p className="soar-action__note">Rejected by you at {stamp(action.at)}.</p>}
        {action.state === 'waiting' && action.reasons?.length > 0 && !pick && (
          <p className="soar-action__note">Waits for you: {action.reasons.join(' ')}</p>
        )}
        {pick && <Pick action={action} onApprove={onApprove} onReject={onReject} />}
        {action.state === 'waiting' && !pick && (
          <div className="soar-action__buttons">
            <Button size="sm" onClick={() => onApprove()}>
              Approve
            </Button>
            <Button size="sm" kind="ghost" onClick={onReject}>
              Reject
            </Button>
          </div>
        )}
      </div>
    </li>
  )
}

function Triage({ run, item, config }) {
  const plan = config.triage.pipelines[item.kind] ?? []
  const steps = stepsOf(run, plan, config.triage.steps)
  const summary = summarizeRun(run, steps, item.kind)
  if (run.status === 'running') {
    return (
      <InlineLoading
        className="soar-step__busy"
        description={summary?.by ? `${summary.text}, by ${summary.by}` : (summary?.text ?? 'Triaging')}
      />
    )
  }
  const r = run.result
  if (!r) return <p className="soar-step__text">{run.error || 'Stopped before it finished.'}</p>
  const use = usageOf(run)
  return (
    <div className="soar-step__outcome">
      <OutcomeTags run={run} kind={item.kind} />
      {r.action && <span className="soar-step__text">{shortAction(r.action.choice.option)}</span>}
      <span className="soar-step__meta">
        {plural(use.adapter, 'adapter call', 'adapter calls')}, {ms(use.took)}
      </span>
    </div>
  )
}

function Indicators({ found }) {
  if (!found) return null
  const items = found.observables || []
  const theirs = items.filter((o) => o.ioc === true).length
  const text = !items.length
    ? 'The alert has no IPs, domains, URLs, emails or hashes.'
    : found.method === 'adapter'
      ? `${adapterName('ioc_extraction')} marked ${theirs} of ${items.length} as the attacker’s.`
      : `${plural(items.length, 'pattern match', 'pattern matches')}. ${adapterName('ioc_extraction')} isn’t in this model, so you choose what to block.`
  return (
    <>
      <p className="soar-step__text">{text}</p>
      {found.method === 'adapter' && <ObservableList result={found} />}
    </>
  )
}

function Case({ item, run, kase, config, onRun, onRespond, onApprove, onReject }) {
  const state = caseState(run, kase)
  const result = run?.result
  return (
    <article className="soar-case" aria-labelledby="soar-case-title">
      <header className="soar-case__head">
        <Link to="/soar" className="soar-case__back">
          <ArrowLeft size={16} aria-hidden="true" /> All cases
        </Link>
        <h2 id="soar-case-title" className="soar-case__title">
          {item.title}
        </h2>
        <div className="soar-case__meta">
          <SeverityTag severity={item.severity} />
          <span>{item.id}</span>
          <span>{KIND_LABEL[item.kind] ?? item.kind}</span>
          <Link to={`/alerts/${encodeURIComponent(item.id)}`}>See the whole triage</Link>
        </div>
      </header>

      {state.key === 'new' ? (
        <div className="soar-case__start">
          <p>The playbook hasn’t run on this case.</p>
          <Button size="md" onClick={onRun}>
            Run the playbook
          </Button>
        </div>
      ) : (
        <ol className="soar-steps">
          <li className="soar-step">
            <h3 className="soar-step__title">Triage with Granite Switch</h3>
            <Triage run={run} item={item} config={config} />
            {(state.key === 'stopped' || (run.status !== 'running' && !result)) && (
              <Button size="sm" kind="tertiary" onClick={onRun}>
                Run it again
              </Button>
            )}
          </li>
          {result?.observables && (
            <li className="soar-step">
              <h3 className="soar-step__title">Find what to block</h3>
              <Indicators found={result.observables} />
            </li>
          )}
          {result && (
            <li className="soar-step">
              <h3 className="soar-step__title">Respond</h3>
              {kase ? (
                kase.actions.length ? (
                  <ul className="soar-actions">
                    {kase.actions.map((a, i) => (
                      <Action
                        key={a.type}
                        action={a}
                        onApprove={(chosen) => onApprove(i, chosen)}
                        onReject={() => onReject(i)}
                      />
                    ))}
                  </ul>
                ) : (
                  <p className="soar-step__text">The response plan has no actions for this case.</p>
                )
              ) : (
                <div className="soar-case__start">
                  <p className="soar-step__text">This triage ran before the SOAR had the case.</p>
                  <Button size="sm" kind="tertiary" onClick={onRespond}>
                    Run the response
                  </Button>
                </div>
              )}
            </li>
          )}
        </ol>
      )}

      {kase?.log.length > 0 && (
        <section className="soar-log" aria-labelledby="soar-log-title">
          <h3 id="soar-log-title" className="soar-step__title">
            Case log
          </h3>
          <ol className="soar-log__list">
            {kase.log.map((e, i) => (
              <li key={`${e.at}-${i}`}>
                <time dateTime={e.at}>{stamp(e.at)}</time>
                <span>{e.text}</span>
              </li>
            ))}
          </ol>
        </section>
      )}
    </article>
  )
}

export default function Soar({ id }) {
  const { config, runs, cases, startTriage, respond, approveAction, rejectAction } = useStore()
  const [items, setItems] = useState(null)
  const [error, setError] = useState('')
  const listRef = useRef(null)
  useEffect(() => {
    listAlerts().then(
      (d) => setItems(d.items),
      (e) => setError(e.message),
    )
  }, [])
  const sorted = useMemo(
    () => (items ? [...items].sort((a, b) => SEVERITIES.indexOf(a.severity) - SEVERITIES.indexOf(b.severity)) : []),
    [items],
  )
  const selected = sorted.find((x) => x.id === id) ?? (id ? null : sorted[0])

  // The open case in view in the list, which scrolls on its own beside the case.
  useEffect(() => {
    const nav = listRef.current
    const item = nav?.querySelector('[aria-current="page"]')
    if (!nav || !item) return
    const top = item.offsetTop
    if (top < nav.scrollTop || top + item.offsetHeight > nav.scrollTop + nav.clientHeight) {
      nav.scrollTop = top - nav.clientHeight / 3
    }
  }, [selected?.id, items])
  const all = Object.values(cases).flatMap((c) => c.actions)
  const waiting = all.filter((a) => a.state === 'waiting').length
  const taken = all.filter((a) => a.state === 'done').length

  const run = async (item) => {
    try {
      startTriage(await getAlert(item.id))
    } catch (e) {
      setError(e.message)
    }
  }

  return (
    <div className={`workspace soc-soar${id ? ' soc-soar--open' : ''}`}>
      <header className="page-head">
        <div className="page-head__text">
          <h1 className="page-head__title">SOAR</h1>
          <p className="page-head__lede">
            A mock SOAR running a response playbook on each alert. The cases and the tools it acts on are simulated.
            The triage is real: the Granite Switch adapters decide the verdict, the next action and what to block. An
            action runs on its own only when no check argues against it. The rest wait for you.
          </p>
        </div>
        <dl className="page-head__facts">
          <div>
            <dt>Waiting for you</dt>
            <dd>{plural(waiting, 'action', 'actions')}</dd>
          </div>
          <div>
            <dt>Taken</dt>
            <dd>{plural(taken, 'action', 'actions')}</dd>
          </div>
        </dl>
      </header>

      {error && <InlineNotification kind="error" lowContrast hideCloseButton title="Couldn’t load the cases" subtitle={error} />}
      {!items && !error && <InlineLoading description="Loading the cases…" />}

      {items && config && (
        <div className="soar">
          <nav className="soar-list" aria-label="Cases" ref={listRef}>
            <ul>
              {sorted.map((x) => {
                const s = caseState(runs[x.id], cases[x.id])
                return (
                  <li key={x.id}>
                    <Link
                      to={`/soar/${encodeURIComponent(x.id)}`}
                      className="soar-list__item"
                      aria-current={selected?.id === x.id ? 'page' : undefined}
                    >
                      <div className="soar-list__top">
                        <SeverityTag severity={x.severity} />
                        <span>{x.id}</span>
                      </div>
                      <div className="soar-list__title">{x.title}</div>
                      <div className="soar-list__state" data-state={s.key}>
                        {s.label}
                      </div>
                    </Link>
                  </li>
                )
              })}
            </ul>
          </nav>
          {selected ? (
            <Case
              item={selected}
              run={runs[selected.id]}
              kase={cases[selected.id]}
              config={config}
              onRun={() => run(selected)}
              onRespond={() => respond(selected, runs[selected.id].result)}
              onApprove={(i, chosen) => approveAction(selected, i, chosen)}
              onReject={(i) => rejectAction(selected.id, i)}
            />
          ) : (
            <p className="soar-case">
              No case {id}. <Link to="/soar">See all cases</Link>.
            </p>
          )}
        </div>
      )}
    </div>
  )
}
