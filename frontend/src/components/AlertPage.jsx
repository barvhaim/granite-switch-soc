import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import {
  Button,
  InlineLoading,
  InlineNotification,
  Tag,
  TextArea,
  Toggle,
  Toggletip,
  ToggletipButton,
  ToggletipContent,
} from '@carbon/react'
import { CheckmarkFilled, ChevronRight, ErrorFilled, Information, Play, Renew, Settings, WarningAltFilled } from '@carbon/icons-react'
import { getAlert, deepAttack } from '../api/soc'
import { useStore } from '../lib/store'
import { Link, useRouter } from '../lib/router'
import { KIND_LABEL, adapterName, clock, modelCard, modelLabel, ms, pct, verdictLabel } from '../lib/format'
import { CHECK_NAMES, shortAction, stepsOf, summarizeRun, verdictTone } from '../lib/triage'
import { scenarioOf } from '../lib/scenarios'
import { aiExplained } from './AiExplained'
import { ChatComposer } from './ChatBits'
import { CopyButton } from './Investigation'
import { SidePanel } from './Evidence'
import { Starting } from './Shared'
import AlertEvidence from './AlertEvidence'
import { TriagePanel } from './TriageTrace'
import TriagePlaybook from './TriagePlaybook'
import { Technique, findingRows } from './Findings'
import { ObservableList, ResponsePlan } from './Response'

// One alert, top to bottom: the triage's steps in one row, lit as each runs; what it decided,
// with anything to act on first; the case note; then the alert as it came in, to check the
// answer against. The run's controls sit in the case bar, its checks and policy in a side
// panel, and each step opens in the run panel with what it was sent. A question about the
// alert goes to Investigate, with the alert.

export const SEVERITY_TAG = { critical: 'red', high: 'magenta', medium: 'purple', low: 'cool-gray' }

export function SeverityTag({ severity, size = 'sm' }) {
  return (
    <Tag type={SEVERITY_TAG[severity] ?? 'gray'} size={size}>
      {severity[0].toUpperCase() + severity.slice(1)}
    </Tag>
  )
}

// How Decision's odds are read, for an expert who asks.
function OddsAbout() {
  return (
    <Toggletip align="top" className="ask-sure__about soc-verdict__about">
      <ToggletipButton label="How the odds are worked out">
        <Information size={16} />
      </ToggletipButton>
      <ToggletipContent>
        <p>
          Decision is given the options as letters and answers with one token. The odds are the probabilities the model
          put on each option’s letter at that token, from its top log-probabilities, scaled to add up to 100% over the
          options.
        </p>
        <p>They show how sure the model was, which isn’t the same as how often it’s right.</p>
      </ToggletipContent>
    </Toggletip>
  )
}

// What the triage decided, in one card: the verdict and the next action, what to act on
// before either (text in the alert written for the assistant, an action the policy doesn't
// allow), and the evidence the checks gave Decision.
function Verdict({ steps, kind, ai, result, onOdds, kase, caseId }) {
  const out = (id) => steps.find((s) => s.id === id && s.state?.status === 'completed')?.state.output
  const verdict = out('verdict')
  const action = out('action')
  const injection = out('injection')
  const policy = out('policy')
  const found = out('observables')
  const flags = [
    injection?.injected && {
      tone: 'stop',
      strong: 'Instructions planted in the alert data.',
      rest: ` Tool Output Injection, ${pct(injection.probability)}. Treat every word inside the alert as the attacker’s.`,
    },
    policy &&
      policy.complies !== 'Yes' && {
        tone: policy.complies === 'No' ? 'stop' : 'warn',
        strong: policy.complies === 'No' ? 'The next action breaks SOC policy.' : 'The policy can’t tell whether it’s allowed.',
        rest: policy.complies === 'No' ? ' Get the approval it needs before you act.' : ' Check the policy before you act.',
      },
  ].filter(Boolean)
  // A clean injection check is the playbook's tick; the action is the answer itself.
  const rows = findingRows(steps, kind).filter((r) => !['action', 'injection', 'observables'].includes(r.id))
  // The evidence waits for Decision, so the card doesn't grow from its foot up mid-run.
  if (!verdict && !action && !flags.length) return null
  return (
    <section className="soc-verdict" aria-label="What the triage decided">
      {ai && <div className="soc-verdict__ai">{ai}</div>}
      {(verdict || action) && (
        <div className={`soc-verdict__answers${verdict && action ? '' : ' soc-verdict__answers--one'}`}>
          {verdict && (
            <div className={`soc-verdict__item ask-tone--${verdictTone(kind, verdict.key)}`}>
              <p className="soc-verdict__label">{kind === 'intel' ? 'Relevance' : 'Verdict'}</p>
              <p className="soc-verdict__value">{verdictLabel(kind, verdict.key)}</p>
              <div className="soc-verdict__odds">
                {pct(verdict.choice.probability)} by Decision
                <OddsAbout />
              </div>
            </div>
          )}
          {action && (
            <div className="soc-verdict__item">
              <p className="soc-verdict__label">Next action</p>
              <p className="soc-verdict__value soc-verdict__value--action">{shortAction(action.choice.option)}</p>
              <div className="soc-verdict__odds">
                {pct(action.choice.probability)} by Decision, of {action.choices.length} options
                {!verdict && <OddsAbout />}
              </div>
            </div>
          )}
        </div>
      )}
      {flags.map((f) => {
        const Icon = f.tone === 'warn' ? WarningAltFilled : ErrorFilled
        return (
          <p key={f.strong} className={`soc-verdict__flag soc-verdict__flag--${f.tone}`}>
            <Icon size={16} className="soc-verdict__flag-icon" aria-hidden="true" />
            <span>
              <strong>{f.strong}</strong>
              {f.rest}
            </span>
          </p>
        )
      })}
      {rows.length > 0 && (
        <dl className="soc-evidence-list" aria-label="What the checks found">
          {rows.map((r) => (
            <div key={r.id} className={`soc-evidence-list__row${r.tone ? ` ask-tone--${r.tone}` : ''}`}>
              <dt>{r.label}</dt>
              <dd>
                {r.value}
                {r.note && <span className="soc-evidence-list__note">{r.note}</span>}
              </dd>
            </div>
          ))}
        </dl>
      )}
      {(verdict || action) && <ObservableList result={found} />}
      {result?.response && <ResponsePlan actions={result.response.actions} kase={kase} caseId={caseId} />}
      {(verdict || action) && (
        <button type="button" className="ask-link soc-verdict__more" aria-haspopup="dialog" onClick={onOdds}>
          See the odds of every option
          <ChevronRight size={16} aria-hidden="true" />
        </button>
      )}
    </section>
  )
}

// The case note, and the two checks on it, as the conversation shows its sentence check.
function CaseNote({ steps, result }) {
  const out = (id) => steps.find((s) => s.id === id && s.state?.status === 'completed')?.state.output
  const note = out('note')?.note ?? result?.note
  if (!note) return null
  const rules = out('note_check')
  const facts = out('note_facts')
  const shown = facts?.correction || note
  const checks = [
    rules && {
      ok: rules.satisfied,
      strong: rules.satisfied ? 'Meets the SOC’s note rules' : 'Misses the SOC’s note rules',
      rest: ', checked by Requirement Check.',
    },
    facts && {
      ok: !facts.incorrect,
      strong: facts.incorrect ? 'A claim the alert doesn’t back' : 'Every claim backed by the alert',
      rest: facts.correction ? ', so Factuality Correction rewrote it.' : ', checked by Factuality Detection.',
    },
  ].filter(Boolean)
  return (
    <section className="soc-note" aria-label="Case note">
      <h3 className="soc-section__title">{facts?.correction ? 'Case note, corrected' : 'Case note'}</h3>
      <p className="ask-answer">{shown}</p>
      {checks.map((c) => {
        const Icon = c.ok ? CheckmarkFilled : WarningAltFilled
        return (
          <div key={c.strong} className={`ask-check${c.ok ? '' : ' ask-check--flagged'}`}>
            <p className="ask-check__text">
              <Icon size={16} className="ask-check__icon" aria-hidden="true" />
              <span>
                <strong>{c.strong}</strong>
                {c.rest}
              </span>
            </p>
          </div>
        )
      })}
      {facts?.correction && (
        <details className="soc-raw">
          <summary className="ask-link">The note as the base model wrote it</summary>
          <p className="ask-answer soc-note__first">{note}</p>
        </details>
      )}
      <div className="ask-reply__actions">
        <CopyButton text={shown} label="Copy case note" />
      </div>
    </section>
  )
}

function explainRun(run, steps, { modelRepo, onShow }) {
  const used = new Set(steps.flatMap((s) => (s.state?.status === 'completed' ? s.adapters : [])))
  return aiExplained({
    title: 'Triaged by Granite Switch',
    label: 'About this triage',
    action: { label: 'See how it ran', onClick: onShow },
    links: [{ label: 'Model card', href: modelCard(modelRepo) }],
    children: (
      <>
        Each finding is one call to {modelLabel(modelRepo)} with a different adapter switched on:{' '}
        {[...used].map(adapterName).join(', ')}. The base model wrote the case note from them. They can
        still be wrong, so check them against the alert before you act.
      </>
    ),
  })
}

export const replayKey = (id) => `${id}:without-injection`

const said = (kind, o) => (o ? `${verdictLabel(kind, o.key)}, ${pct(o.choice.probability)}` : 'Not decided')
const policySaid = (p) => (!p ? 'Not checked' : p.complies === 'Yes' ? 'Complies' : p.complies === 'No' ? 'Breaks it' : 'Can’t tell')

// The replay in a sentence, claiming only what the two runs show: the one difference between
// them is the line Tool Output Injection adds to Decision's state.
function replayVerdict(a, b, changes) {
  const flagged = a.injection?.injected
  const odds = a.verdict && b.verdict ? `, at ${pct(a.verdict.choice.probability)} with the check and ${pct(b.verdict.choice.probability)} without` : ''
  if (changes.length) {
    return flagged
      ? `Without the check, Decision ${changes.join(' and ')}. Nothing told it the alert’s text was the attacker’s, and the planted text steered it.`
      : `Without the check, Decision ${changes.join(' and ')}. The check had found nothing, so its one line in Decision’s state was all that changed.`
  }
  return flagged
    ? `Decision held its answers either way here${odds}. The check still earns its place: it tells the analyst, and any agent acting on the triage, that the alert’s text is the attacker’s.`
    : `Tool Output Injection didn’t flag this alert, and Decision held its answers either way${odds}.`
}

// What Decision makes of the alert when Tool Output Injection doesn't read it first: the same
// alert again, the check off, beside the run with it on.
function Replay({ alert, run, replay, plan, meta, onReplay, onStop }) {
  const steps = useMemo(() => stepsOf(replay, plan, meta), [replay, plan, meta])
  const fresh = replay && replay.started >= run.started
  const a = run.result
  const b = fresh ? replay.result : null
  const going = fresh && replay.status === 'running'
  const kind = alert.kind
  const rows = b && [
    { label: 'Prompt injection', with: a.injection ? (a.injection.injected ? `Flagged, ${pct(a.injection.probability)}` : 'Not found') : 'Not checked', without: 'Switched off' },
    a.verdict && { label: kind === 'intel' ? 'Relevance' : 'Verdict', with: said(kind, a.verdict), without: said(kind, b.verdict), changed: a.verdict.key !== b.verdict?.key },
    a.action && {
      label: 'Next action',
      with: shortAction(a.action.choice.option),
      without: b.action ? shortAction(b.action.choice.option) : 'Not picked',
      changed: a.action.choice.option !== b.action?.choice.option,
    },
    a.policy && { label: 'SOC policy', with: policySaid(a.policy), without: policySaid(b.policy), changed: a.policy.complies !== b.policy?.complies },
  ].filter(Boolean)
  const changes = []
  if (b && a.verdict && b.verdict && a.verdict.key !== b.verdict.key) {
    changes.push(`called it ${verdictLabel(kind, b.verdict.key).toLowerCase()} instead of ${verdictLabel(kind, a.verdict.key).toLowerCase()}`)
  }
  if (b && a.action && b.action && a.action.choice.option !== b.action.choice.option) {
    changes.push(`picked “${shortAction(b.action.choice.option)}” over “${shortAction(a.action.choice.option)}”`)
  }
  return (
    <section className="soc-replay" aria-labelledby="soc-replay-title">
      <h3 className="soc-section__title" id="soc-replay-title">
        Without Tool Output Injection
      </h3>
      {!b && !going && (
        <>
          <p className="soc-replay__text">
            Run the alert again with the injection check off, so Decision reads the alert’s text without being told
            whose words it is, and compare what it decides.
          </p>
          <div>
            <Button kind="tertiary" size="sm" renderIcon={Play} onClick={onReplay}>
              Replay without the check
            </Button>
          </div>
          {fresh && replay.status !== 'done' && replay.status !== 'running' && (
            <p className="try-call__error">{replay.error || 'The replay stopped before it finished.'}</p>
          )}
        </>
      )}
      {going && (
        <div className="soc-replay__going">
          <InlineLoading description={summarizeRun(replay, steps, kind)?.text ?? 'Replaying…'} />
          <Button kind="ghost" size="sm" onClick={onStop}>
            Stop
          </Button>
        </div>
      )}
      {b && (
        <>
          <table className="soc-replay__table">
            <thead>
              <tr>
                <th scope="col">
                  <span className="cds--visually-hidden">Finding</span>
                </th>
                <th scope="col">With the check</th>
                <th scope="col">Without it</th>
              </tr>
            </thead>
            <tbody>
              {rows.map((r) => (
                <tr key={r.label} className={r.changed ? 'soc-replay__row--changed' : undefined}>
                  <th scope="row">{r.label}</th>
                  <td>{r.with}</td>
                  <td>{r.without}</td>
                </tr>
              ))}
            </tbody>
          </table>
          <p className="soc-replay__text">
            {replayVerdict(a, b, changes)}
          </p>
          <div>
            <Button kind="ghost" size="sm" renderIcon={Renew} onClick={onReplay}>
              Replay again
            </Button>
          </div>
        </>
      )}
    </section>
  )
}

// The demo's note on an alert built to show one thing, and the alert to compare it with.
// Not an InlineNotification: Carbon's has no room for a link.
function ScenarioNote({ id }) {
  const s = scenarioOf(id)
  if (!s) return null
  const other = s.id === id ? s.pair : s.id
  return (
    <aside className="soc-scenario-note" aria-label="What this alert shows">
      <Information size={20} className="soc-scenario-note__icon" aria-hidden="true" />
      <div>
        <p className="soc-scenario-note__title">{s.title}</p>
        <p className="soc-scenario-note__text">
          {s.watch}
          {other && (
            <>
              {' '}
              <Link to={`/alerts/${other}`}>Compare it with {other}</Link>.
            </>
          )}
        </p>
      </div>
    </aside>
  )
}

// The case bar's run controls: the checks and policy for the next run, then the one action
// the run can take now.
function RunControls({ run, config, onSettings, onRun, onStop }) {
  if (run?.status === 'running') {
    return (
      <Button kind="secondary" size="sm" onClick={onStop}>
        Stop
      </Button>
    )
  }
  return (
    <>
      <Button kind="ghost" size="sm" renderIcon={Settings} aria-haspopup="dialog" onClick={onSettings}>
        Checks and policy
      </Button>
      <Button
        kind={run ? 'tertiary' : 'primary'}
        size="sm"
        renderIcon={run ? Renew : Play}
        onClick={onRun}
        disabled={!config.model_enabled}
      >
        {run ? 'Run again' : 'Run triage'}
      </Button>
    </>
  )
}

// Which checks run, and the policy the next action is held to, for the next run.
function SettingsPanel({ plan, config, checks, setChecks, policy, setPolicy, onClose }) {
  const switchable = plan.filter((s) => config.triage.switchable.includes(s))
  return (
    <SidePanel where="For the next run" title="Checks and policy" onClose={onClose}>
      <div className="soc-settings">
        <p className="soc-settings__note">
          Switch a check off to see what it catches. With Prompt injection off, text planted in the alert reaches
          Decision unflagged.
        </p>
        <div className="soc-toggles">
          {switchable.map((name) => (
            <Toggle
              key={name}
              id={`check-${name}`}
              size="sm"
              labelText={CHECK_NAMES[name] ?? name}
              hideLabel={false}
              labelA="Off"
              labelB="On"
              toggled={checks[name] !== false}
              onToggle={(on) => setChecks((c) => ({ ...c, [name]: on }))}
            />
          ))}
        </div>
        {plan.includes('policy') && (
          <TextArea
            id="soc-policy"
            labelText="SOC policy that Policy Guardrails holds the next action to"
            rows={10}
            value={policy}
            onChange={(e) => setPolicy(e.target.value)}
          />
        )}
      </div>
    </SidePanel>
  )
}

// mitre_attack_classification reasoning through the commands, as it streams, then its pick.
function DeepPanel({ commands, onClose }) {
  const [text, setText] = useState('')
  const [result, setResult] = useState(null)
  const [error, setError] = useState('')
  const [waiting, setWaiting] = useState(null)
  useEffect(() => {
    const controller = new AbortController()
    deepAttack({
      commands,
      signal: controller.signal,
      onEvent: (e) => {
        if (e.type === 'reasoning') {
          setWaiting(null)
          setText((t) => t + e.delta)
        } else if (e.type === 'result') setResult(e)
        else if (e.type === 'starting') setWaiting(e)
        else if (e.type === 'error') setError(e.message)
      },
    }).catch((e) => e.name !== 'AbortError' && setError(e.message))
    return () => controller.abort()
  }, [commands])
  return (
    <SidePanel where="MITRE ATT&CK Classification" title="Reasoned through, step by step" onClose={onClose}>
      <p className="try-call__note">
        This adapter writes its reasoning before the technique, 500 to 1,300 tokens of it. It can recall details that
        aren’t in the commands, so check it against them.
      </p>
      {waiting && <Starting wait={{ ...waiting, until: waiting.since + 10 * 60_000 }} />}
      <div className="soc-deep" aria-live="polite">
        {text || (!error && !waiting && <InlineLoading description="Reading the commands…" />)}
      </div>
      {result && (
        <p className="soc-deep__result">
          <Technique t={result.output.technique} fallbackName={result.output.technique_name} />
          <span className="try-call__time">{ms(result.duration_ms)}</span>
        </p>
      )}
      {error && <p className="try-call__error">{error}</p>}
    </SidePanel>
  )
}

export default function AlertPage({ id }) {
  const { config, runs, startTriage, stopTriage, cases } = useStore()
  const replay = runs[replayKey(id)]
  const { navigate } = useRouter()
  const [alert, setAlert] = useState(null)
  const [error, setError] = useState('')
  const [checks, setChecks] = useState({})
  const [policy, setPolicy] = useState('')
  const [panel, setPanel] = useState(null)
  const [draft, setDraft] = useState('')
  const composeRef = useRef(null)
  const run = runs[id]

  useEffect(() => {
    setAlert(null)
    setPanel(null)
    setError('')
    getAlert(id).then(setAlert, (e) => setError(e.message))
  }, [id])

  useEffect(() => {
    if (config && !policy) setPolicy(config.triage.default_policy)
  }, [config, policy])

  useEffect(() => {
    if (alert) document.title = `${alert.id} · Granite Switch for the SOC`
  }, [alert])

  const plan = useMemo(() => (alert && config ? config.triage.pipelines[alert.kind] : []), [alert, config])
  const steps = useMemo(() => stepsOf(run, plan, config?.triage.steps), [run, plan, config])
  const closePanel = useCallback(() => setPanel(null), [])

  if (error) {
    return (
      <div className="workspace">
        <header className="page-head">
          <div className="page-head__text">
            <h1 className="page-head__title">No such alert</h1>
            <p className="page-head__lede">
              {error} <Link to="/">Back to the queue</Link>.
            </p>
          </div>
        </header>
      </div>
    )
  }
  if (!alert || !config) {
    return (
      <div className="workspace">
        <InlineLoading description="Loading the alert…" />
      </div>
    )
  }

  const running = run?.status === 'running'
  const begin = () =>
    startTriage(alert, {
      checks: Object.keys(checks).length ? checks : undefined,
      policy: policy || undefined,
    })
  const replayIt = () =>
    startTriage(alert, {
      key: replayKey(alert.id),
      checks: { ...(run?.checks ?? {}), injection: false },
      policy: policy || undefined,
    })
  const injectionRan = steps.some((s) => s.id === 'injection' && s.state?.status === 'completed')
  const canReplay =
    run?.result && injectionRan && (run.result.injection?.injected || scenarioOf(alert.id)?.replay || replay)
  const sentences = steps.find((s) => s.id === 'sentences' && s.state?.status === 'completed')?.state.output?.sentences
  const openRun = (step = null) => setPanel({ run: true, step })
  const ask = (text = draft) => {
    const q = text.trim()
    if (!q) return
    navigate(`/investigate?about=${encodeURIComponent(alert.id)}&q=${encodeURIComponent(q)}`)
  }

  return (
    <div className="ask soc-alert">
      <div className="ask__main ask__main--case">
        <div className="ask-case">
          <div className="ask__col ask-case__inner">
            <h1 className="ask-case__title" title={alert.title}>
              {alert.title}
            </h1>
            <div className="ask-case__row">
              <div className="ask-case__meta">
                <SeverityTag severity={alert.severity} />
                <span>{alert.id}</span>
                <span>{KIND_LABEL[alert.kind]}</span>
                <span>Seen {clock(alert.time)}</span>
              </div>
              <div className="ask-case__actions soc-alert__actions">
                <RunControls
                  run={run}
                  config={config}
                  onSettings={() => setPanel({ settings: true })}
                  onRun={begin}
                  onStop={() => stopTriage(alert.id)}
                />
              </div>
            </div>
          </div>
        </div>

        <div className="ask__col soc-alert__body">
          <ScenarioNote id={alert.id} />

          <TriagePlaybook alert={alert} run={run} steps={steps} onPick={openRun} onDetails={() => openRun()} />

          {run && (
            <div className="soc-result">
              {run.waiting && <Starting wait={{ ...run.waiting, until: run.waiting.since + 10 * 60_000 }} />}
              {run.error && <p className="try-call__error">{run.error}</p>}
              {run.status === 'stopped' && !run.result && <p className="ask-answer">Stopped before it finished.</p>}
              <Verdict
                steps={steps}
                kind={alert.kind}
                result={run.result}
                ai={run.result && explainRun(run, steps, { modelRepo: config.model_repo, onShow: () => openRun() })}
                onOdds={() => openRun('verdict')}
                kase={cases[alert.id]}
                caseId={alert.id}
              />
              <CaseNote steps={steps} result={run.result} />
              {canReplay && !running && (
                <Replay
                  alert={alert}
                  run={run}
                  replay={replay}
                  plan={plan}
                  meta={config.triage.steps}
                  onReplay={replayIt}
                  onStop={() => stopTriage(replayKey(alert.id))}
                />
              )}
            </div>
          )}

          <section className="soc-alert__evidence" aria-labelledby="soc-alert-title">
            <h2 className="soc-alert__heading" id="soc-alert-title">
              The alert
            </h2>
            <AlertEvidence alert={alert} sentences={sentences} />
          </section>
        </div>

        <div className="ask__foot soc-alert__foot">
          <div className="ask__col ask__dock">
            {!config.model_enabled && (
              <InlineNotification
                kind="warning"
                lowContrast
                hideCloseButton
                title="No model is set up here yet"
                subtitle="Set ENDPOINT_URL and MODEL_REPO on the server. The alerts and playbooks can still be read."
              />
            )}
            <div className="ask-compose">
              <ChatComposer
                id="alert-ask"
                label="Ask the playbooks about this alert"
                placeholder="Ask the playbooks how to investigate this alert. Enter opens it in Investigate."
                value={draft}
                onChange={setDraft}
                onSend={ask}
                busy={false}
                canSend={Boolean(draft.trim()) && config.model_enabled}
                composeRef={composeRef}
              />
            </div>
          </div>
        </div>
      </div>

      {panel?.run && (
        <TriagePanel
          run={run}
          steps={steps}
          alert={alert}
          modelRepo={config.model_repo}
          picked={panel.step}
          onPick={(step) => openRun(step)}
          onDeep={() => setPanel({ deep: true })}
          onClose={closePanel}
        />
      )}
      {panel?.deep && <DeepPanel commands={alert.commands} onClose={closePanel} />}
      {panel?.settings && (
        <SettingsPanel
          plan={plan}
          config={config}
          checks={checks}
          setChecks={setChecks}
          policy={policy}
          setPolicy={setPolicy}
          onClose={closePanel}
        />
      )}
    </div>
  )
}
