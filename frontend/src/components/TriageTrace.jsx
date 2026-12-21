import { useEffect, useRef } from 'react'
import RunMap from './RunMap'
import { SidePanel } from './Evidence'
import { bringIntoView } from './Shared'
import { RequestTrace, StepFinding } from './Findings'
import { adapterName, ms, plural } from '../lib/format'
import { SKIPPED, byLine, calledAdapters } from '../lib/triage'

// The run panel an alert's playbook opens: the triage as a map of its calls to the one model,
// then each step with what it found and what it was sent.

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
