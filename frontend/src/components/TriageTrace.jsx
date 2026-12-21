import { useEffect, useRef, useState } from 'react'
import { ChevronRight } from '@carbon/icons-react'
import RunMap from './RunMap'
import { SidePanel } from './Evidence'
import { bringIntoView } from './Shared'
import { ICONS, SwitchView, TimeView, modelPhrase, useTicking } from './Trace'
import { RequestTrace, StepFinding } from './Findings'
import { adapterName, ms, plural } from '../lib/format'
import { SKIPPED, TIME_KINDS, byLine, calledAdapters, partsOf, positionsOf, stanceOf, stepView } from '../lib/triage'

// Beside the alert on a wide screen, as beside the conversation: the one model with this
// triage's adapters, lit as each step switches one on, the time each call took, and the
// steps, filling in as the server reports them. Each step that ran opens in the run panel
// with what it found and what it was sent.

function said(run, steps, preview) {
  const pointed = run?.status !== 'running' && preview && steps.find((s) => s.id === preview)
  if (pointed) {
    return pointed.adapters.length
      ? `${pointed.title}: switches on ${pointed.adapters.map(adapterName).join(', then ')}`
      : `${pointed.title}: no adapter, the base model writes it`
  }
  if (!run) return 'Point at a step below to see what it switches on.'
  if (run.status === 'running') {
    if (run.waiting) return 'Waiting for the model to start.'
    const running = steps.find((s) => s.state?.status === 'running')
    if (!running) return 'Switching to the next adapter'
    return running.adapters.length
      ? `On now: ${adapterName(running.adapters[0])}`
      : 'No adapter on: the base model writes the case note'
  }
  const used = new Set(steps.flatMap(calledAdapters)).size
  return used ? `${plural(used, 'adapter', 'adapters')} switched on, all in this one model` : 'No adapter ran'
}

export function TriageSwitch({ run, steps, modelRepo, served, preview }) {
  const live = run?.status === 'running' && !run.waiting
  useTicking(live)
  const stance = stanceOf(run, steps)
  // A step pointed at while nothing runs shows where it puts the switch, at rest.
  const pointed = run?.status !== 'running' && preview && steps.find((s) => s.id === preview)
  const at = pointed ? (pointed.adapters[0] ?? 'base') : stance.at
  const positions = positionsOf(run, steps, served)
  const index = positions.findIndex((p) => p.id === at)
  const stood = useRef(0)
  if (index >= 0) stood.current = index
  const kind = at === 'base' ? 'base' : at ? 'adapter' : 'rest'
  const adapters = positions.filter((p) => p.id !== 'base').length
  return (
    <SwitchView
      kind={kind}
      busy={stance.busy}
      at={at}
      stood={stood.current}
      index={index}
      positions={positions}
      lede={
        <>
          {modelPhrase(modelRepo)}. This triage switches on {plural(adapters, 'adapter', 'adapters')} in it, one
          call at a time.
        </>
      }
      said={said(run, steps, preview)}
    >
      <TimeView
        parts={run ? partsOf(run, steps) : []}
        live={live}
        kinds={TIME_KINDS}
        empty={
          !run
            ? 'Each call’s time shows here as it runs.'
            : run.waiting
              ? 'The time starts once the model is up. Waking it isn’t counted.'
              : run.status === 'running'
                ? 'Each call’s time shows here as it runs.'
                : 'No step finished, so there’s no time to show.'
        }
      />
    </SwitchView>
  )
}

export default function TriageTrace({ run, steps, alert, modelRepo, served, onPick, onOpenMap }) {
  const [preview, setPreview] = useState(null)
  return (
    <aside className="ask-trace" aria-label="Granite Switch, step by step">
      <TriageSwitch run={run} steps={steps} modelRepo={modelRepo} served={served} preview={preview} />

      <div className="ask-trace__head">
        <h3 className="ask-trace__title">{!run ? 'How a triage runs' : run.status === 'running' ? 'Running' : 'How it ran'}</h3>
        <p className="ask-trace__for">
          {run ? alert.title : `These ${steps.length} steps, in order. A check you switch off is skipped.`}
        </p>
        {run?.waiting && <p className="ask-trace__wake">The model is starting. The steps begin once it’s up.</p>}
      </div>

      <ol className="ask-trace__steps">
        {steps.map((step) => {
          const view = stepView(step, run, alert.kind)
          const Icon = ICONS[view.status] ?? ICONS.waiting
          const body = (
            <>
              <Icon size={16} className="ask-trace__icon" aria-hidden="true" />
              <span className="ask-trace__name">{view.status === 'running' ? `${step.doing}…` : step.title}</span>
              <span className="ask-trace__time">{view.time != null ? ms(view.time) : (view.flag ?? '')}</span>
              <span className="ask-trace__by">{byLine(step)}</span>
              {view.note && <span className="ask-trace__note">{view.note}</span>}
            </>
          )
          return (
            <li
              key={step.id}
              className={`ask-trace__step ask-trace__step--${view.status}`}
              data-step={step.id}
              onPointerEnter={() => setPreview(step.id)}
              onPointerLeave={() => setPreview(null)}
              onFocus={() => setPreview(step.id)}
              onBlur={() => setPreview(null)}
            >
              {run && step.state && step.state.status !== 'skipped' ? (
                <button
                  type="button"
                  className={`ask-trace__row ask-tone--${view.status}`}
                  aria-haspopup="dialog"
                  onClick={() => onPick(step.id)}
                >
                  {body}
                </button>
              ) : (
                <div className={`ask-trace__row ask-tone--${view.status}`}>{body}</div>
              )}
            </li>
          )
        })}
      </ol>

      <div className="ask-trace__foot">
        <p className="ask-trace__fine">Every step is a call to the same model.</p>
        <button type="button" className="ask-link" aria-haspopup="dialog" onClick={onOpenMap}>
          {run ? 'Open the run map' : 'See the run map'}
          <ChevronRight size={16} aria-hidden="true" />
        </button>
      </div>
    </aside>
  )
}

// The triage as a map of its calls to the one model, left to right in the order they run.
export function triageFlow(run, steps) {
  const stateOf = (s) => {
    if (!s.state) return run && run.status !== 'running' ? 'off' : 'idle'
    if (s.state.status === 'running') return run?.status === 'running' ? 'running' : 'error'
    return { completed: 'done', skipped: 'off' }[s.state.status] ?? 'error'
  }
  return {
    direction: 'row',
    cols: steps.length,
    label: `The alert goes through ${plural(steps.length, 'call', 'calls')} to one model: ${steps
      .map((s) => (s.adapters.length ? s.adapters.map(adapterName).join(' and ') : 'the base model'))
      .join(', then ')}.`,
    caption: 'The box is one model. Each call in it switches an adapter on, or none for the case note.',
    steps: steps.map((s, col) => ({
      id: s.id,
      col,
      row: 0,
      inModel: true,
      title: (calledAdapters(s).length ? calledAdapters(s) : s.adapters).map(adapterName).join(' + ') || 'Base model',
      note: s.title,
      state: stateOf(s),
      time: s.state?.status === 'completed' && s.state.duration_ms != null ? ms(s.state.duration_ms) : null,
    })),
    links: steps.slice(1).map((s, i) => ({ from: steps[i].id, to: s.id, side: 'right' })),
  }
}

// The run panel: the map, then every step with what it found and what it was sent.
export function TriagePanel({ run, steps, alert, modelRepo, picked, onPick, onDeep, onClose }) {
  const bodyRef = useRef(null)
  useEffect(() => {
    if (picked) bringIntoView(bodyRef.current, `[data-step="${picked}"]`)
  }, [picked])
  const ended = !run || run.status === 'running' ? null : run.status === 'stopped' ? 'Stopped.' : 'Didn’t finish.'
  return (
    <SidePanel where={run ? 'How it ran' : 'How a triage runs'} title={alert.title} wide onClose={onClose} bodyRef={bodyRef}>
      <RunMap
        modelRepo={modelRepo}
        spec={triageFlow(run, steps)}
        pickable={run ? steps.filter((s) => s.state).map((s) => s.id) : []}
        picked={picked}
        onPick={run ? onPick : undefined}
      />
      <section aria-label="Steps">
        <ul className="try-calls">
          {steps.map((step) => {
            const state = step.state
            const cut = ended != null && state?.status === 'running'
            const status = cut ? 'failed' : (state?.status ?? (run ? 'waiting' : 'planned'))
            const traces = [state?.output?.trace ?? state?.trace, state?.output?.correction_trace].filter(Boolean)
            return (
              <li
                key={step.id}
                className={`try-call try-call--${status}${step.id === picked ? ' try-call--selected' : ''}`}
                data-step={step.id}
              >
                <div className="try-call__head">
                  <span className="try-call__title">{step.title}</span>
                  <span className="try-call__adapter">{byLine(step)}</span>
                  <span className="try-call__time">
                    {status === 'completed' && state.duration_ms != null ? ms(state.duration_ms) : ''}
                    {status === 'skipped' ? (SKIPPED[state.reason] ?? 'Didn’t run') : ''}
                  </span>
                </div>
                {status === 'running' && <p className="try-call__note">Running…</p>}
                {status === 'failed' && <p className="try-call__error">{cut ? ended : (state.message ?? 'This step failed.')}</p>}
                {status === 'completed' && (
                  <StepFinding
                    id={step.id}
                    o={state.output}
                    kind={alert.kind}
                    onDeep={step.id === 'technique' && alert.commands?.length ? onDeep : undefined}
                  />
                )}
                {traces.map((t, i) => (
                  <RequestTrace key={i} trace={t} />
                ))}
              </li>
            )
          })}
        </ul>
        <p className="try-footnote">
          {run ? 'Times are each step on this app’s server. ' : 'Every alert of this kind runs these in order. '}
          Every step calls the same model, with the adapter it names switched on, or none for the case note.
        </p>
      </section>
    </SidePanel>
  )
}
