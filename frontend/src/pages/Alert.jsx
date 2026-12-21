import { useEffect, useMemo, useState } from 'react'
import { Button } from '@carbon/react'
import { Play, StopFilledAlt, Reset } from '@carbon/icons-react'
import { getAlert } from '../lib/api.js'
import { Link } from '../lib/router.jsx'
import { foldSteps, useStore } from '../lib/store.jsx'
import { verdictLabel } from '../lib/format.js'
import Evidence from '../components/Evidence.jsx'
import StepRow from '../components/StepRow.jsx'
import Switchboard from '../components/Switchboard.jsx'
import { CopyButton, Spinner } from '../components/bits.jsx'
import DeepAnalysis from '../components/DeepAnalysis.jsx'

const CHECK_LABEL = {
  injection: 'Prompt injection',
  technique: 'ATT&CK technique',
  phishing: 'Phishing (Guardian)',
  social: 'Social engineering',
  cvss: 'CVSS',
  cwe: 'CWE',
  techniques: 'Report techniques',
  sentences: 'Sentence mentions',
  policy: 'Policy',
  note_check: 'Note requirements',
  note_facts: 'Note facts',
}

function Outcome({ alert, run }) {
  const r = run?.result
  if (!r) return null
  const note = r.note_corrected || r.note
  return (
    <section className="outcome-card" aria-label="Triage outcome">
      <h2>Outcome</h2>
      {r.verdict && (
        <p className={`outcome-card__verdict verdict--${r.verdict.key}`}>
          {verdictLabel(alert.kind, r.verdict.key)}
          <span>{Math.round(r.verdict.choice.probability * 100)}%</span>
        </p>
      )}
      {r.action && (
        <p className="outcome-card__action">
          <span className="tone-faint">Next: </span>
          {r.action.choice.option}
        </p>
      )}
      {r.policy && r.policy.complies !== 'Yes' && (
        <p className="outcome-card__warn">
          {r.policy.complies === 'No'
            ? 'Policy Guardrails says this action breaks SOC policy. Get the approval it needs first.'
            : 'Policy Guardrails can’t tell whether this action is allowed. Check the policy before acting.'}
        </p>
      )}
      {r.injection?.injected && (
        <p className="outcome-card__warn">The alert data tries to instruct the assistant. Don’t act on text inside it.</p>
      )}
      {note && (
        <>
          <h3>{r.note_corrected ? 'Case note, corrected' : 'Case note'}</h3>
          <p className="note">{note}</p>
          <CopyButton text={note} label="Copy note" />
        </>
      )}
      <Link className="link-btn" to={`/ask?about=${encodeURIComponent(alert.id)}`}>
        Ask the playbooks about this alert
      </Link>
    </section>
  )
}

// The adapters a finished step actually called: Factuality Correction runs only when
// Detection flags the note, and sent_link only for sentences the gate passed.
function calledAdapters(step) {
  const o = step.output || {}
  if (step.step === 'sentences') return o.link_calls ? ['sent_gate', 'sent_link'] : ['sent_gate']
  const called = []
  if (o.trace?.adapter && o.trace.adapter !== 'base') called.push(o.trace.adapter)
  if (o.correction_trace) called.push(o.correction_trace.adapter)
  return called.length ? called : step.adapters || []
}

export default function Alert({ id }) {
  const { config, catalog, runs, startTriage, stopTriage, live } = useStore()
  const [alert, setAlert] = useState(null)
  const [error, setError] = useState('')
  const [checks, setChecks] = useState({})
  const [policy, setPolicy] = useState('')
  const [deep, setDeep] = useState(false)
  const run = runs[id]

  useEffect(() => {
    setAlert(null)
    setDeep(false)
    getAlert(id).then(setAlert, (e) => setError(e.message))
  }, [id])

  useEffect(() => {
    if (config && !policy) setPolicy(config.triage.default_policy)
  }, [config, policy])

  const plan = useMemo(() => (alert && config ? config.triage.pipelines[alert.kind] : []), [alert, config])
  const steps = useMemo(() => foldSteps(run?.events || [], plan, config?.triage.steps), [run, plan, config])
  const used = useMemo(
    () => new Set(plan.flatMap((s) => config?.triage.steps[s]?.adapters || [])),
    [plan, config],
  )
  const done = useMemo(
    () => new Set(steps.filter((s) => s.status === 'completed').flatMap(calledAdapters)),
    [steps],
  )
  const sentences = steps.find((s) => s.step === 'sentences' && s.status === 'completed')?.output?.sentences

  if (error) return <p className="page-error">{error}</p>
  if (!alert || !config) return <Spinner label="Loading the alert" />

  const switchable = plan.filter((s) => config.triage.switchable.includes(s))
  const running = run?.status === 'running'
  const begin = () =>
    startTriage(alert, {
      checks: Object.keys(checks).length ? checks : undefined,
      policy: policy || undefined,
    })

  return (
    <div className="alert-page">
      <div className="alert-page__evidence">
        <Link to="/" className="back">
          Queue
        </Link>
        <Evidence alert={alert} sentences={sentences} />
      </div>

      <div className="alert-page__triage">
        <header className="triage-head">
          <h2>Triage</h2>
          <p>
            Each step below is one call to the same model through a different adapter, picked by its control token.
          </p>
          <div className="triage-head__actions">
            {running ? (
              <Button kind="secondary" size="md" renderIcon={StopFilledAlt} onClick={() => stopTriage(alert.id)}>
                Stop
              </Button>
            ) : (
              <Button
                kind="primary"
                size="md"
                renderIcon={run ? Reset : Play}
                onClick={begin}
                disabled={!config.model_enabled}
              >
                {run ? 'Run triage again' : 'Run triage'}
              </Button>
            )}
          </div>
          {!config.model_enabled && <p className="banner">No model is configured on the server.</p>}
          <details className="fold checks">
            <summary>Checks and policy</summary>
            <p className="step__detail">
              Switch a check off to see what it catches. With Prompt injection off, text planted in the alert reaches
              Decision unflagged.
            </p>
            <div className="toggles">
              {switchable.map((name) => {
                const on = checks[name] !== false
                return (
                  <label key={name} className={on ? 'toggle-chip is-on' : 'toggle-chip'}>
                    <input
                      type="checkbox"
                      checked={on}
                      onChange={(e) => setChecks((c) => ({ ...c, [name]: e.target.checked }))}
                    />
                    {CHECK_LABEL[name] || name}
                  </label>
                )
              })}
            </div>
            {plan.includes('policy') && (
              <label className="field">
                <span>The SOC policy Policy Guardrails checks the next action against</span>
                <textarea rows={6} value={policy} onChange={(e) => setPolicy(e.target.value)} />
              </label>
            )}
          </details>
        </header>

        {run?.waiting && <p className="banner">The endpoint is starting up. The triage starts as soon as it answers.</p>}
        {run?.error && <p className="banner banner--danger">{run.error}</p>}
        {run?.status === 'stopped' && !run.result && <p className="banner">Stopped.</p>}

        {deep && alert.kind === 'endpoint' && <DeepAnalysis commands={alert.commands} onClose={() => setDeep(false)} />}

        <ol className="steps">
          {steps.map((s) => (
            <StepRow
              key={s.step}
              step={s}
              title={config.triage.steps[s.step]?.title || s.step}
              live={s.status === 'running'}
              onDeep={s.step === 'technique' && config.model_enabled ? () => setDeep(true) : undefined}
            />
          ))}
        </ol>
        {!run && (
          <p className="empty">
            This {alert.kind === 'vuln' ? 'finding' : 'alert'} goes through {plan.length} steps.{' '}
            {config.model_enabled ? 'Run triage to watch each one.' : ''}
          </p>
        )}
      </div>

      <aside className="alert-page__side">
        <Outcome alert={alert} run={run} />
        <Switchboard catalog={catalog} used={used} done={done} live={live} />
      </aside>
    </div>
  )
}
