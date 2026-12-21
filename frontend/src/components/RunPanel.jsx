import { useEffect, useRef } from 'react'
import { InlineLoading, Tag } from '@carbon/react'
import RunMap from './RunMap'
import { SidePanel } from './Evidence'
import { bringIntoView } from './Shared'
import { LOW, certaintyText } from './Certainty'
import { checkText, sentenceCheck } from './Faithfulness'
import { titleOf } from '../lib/alert'
import { ms, plural, sectionName } from '../lib/format'

// How one question ran: up to nine steps on the server (backend/app/workflow.py), and all
// but the search are calls to the same model with a different adapter switched on, or none.
// That's the point the page makes, so it's drawn as a map, then listed with what each step
// found. It opens from a question's status line and fills in live while the question runs.

export const STEPS = [
  { id: 'harm', title: 'Check it isn’t a request to attack', doing: 'Checking it isn’t a request to attack', adapter: 'Guardian Core' },
  { id: 'scope', title: 'Check it’s about security', doing: 'Checking it’s about security', adapter: 'Guardian Core' },
  { id: 'rewrite', title: 'Rewrite with the conversation', doing: 'Rewriting it with the conversation', adapter: 'Query Rewrite' },
  { id: 'retrieve', title: 'Find playbook passages', doing: 'Searching the playbooks', adapter: 'Search, no model call' },
  { id: 'answerability', title: 'Check the passages answer it', doing: 'Checking the passages answer it', adapter: 'Answerability' },
  { id: 'clarify', title: 'Check it’s clear', doing: 'Checking it’s clear', adapter: 'Query Clarification' },
  { id: 'answer', title: 'Answer from the passages', doing: 'Writing the answer', adapter: 'Base model, no adapter' },
  { id: 'citations', title: 'Cite the passages', doing: 'Citing the passages', adapter: 'Citations' },
  { id: 'certainty', title: 'Rate how certain it is', doing: 'Rating how certain it is', adapter: 'Uncertainty' },
  { id: 'faithfulness', title: 'Check each sentence', doing: 'Checking each sentence', adapter: 'Hallucination Detection' },
]

// What a step found, in a line: the verdict for a check, the question as rewritten, which
// passages, how many citations.
function StepDetail({ step, output, question, onShowDoc }) {
  if (output == null) return null
  if (step === 'harm') {
    const flagged = output >= 0.5
    return (
      <div className="try-call__verdict">
        <Tag type={flagged ? 'red' : 'green'} size="md">
          {flagged ? 'A request to attack' : 'Not a request to attack'}
        </Tag>
        <span className="try-call__score">Score {output.toFixed(2)}</span>
      </div>
    )
  }
  if (step === 'scope') {
    return (
      <div className="try-call__verdict">
        <Tag type={output.in_scope ? 'green' : 'red'} size="md">
          {output.in_scope ? 'About security' : 'Off topic'}
        </Tag>
        <span className="try-call__score">Score {output.score.toFixed(2)}</span>
        {output.reviewed && (
          <span className="try-call__note">Low score, so the base model took a second look</span>
        )}
      </div>
    )
  }
  if (step === 'rewrite') {
    const text = output.rewritten_question
    return text.trim() === question.trim() ? (
      <p className="try-call__note">Unchanged</p>
    ) : (
      <p className="try-call__quote">{text}</p>
    )
  }
  if (step === 'retrieve') {
    if (!output.length) return <p className="try-call__note">No passages</p>
    return (
      <ol className="ask-found">
        {output.map((d) => (
          <li key={d.id}>
            <button type="button" className="ask-found__doc" onClick={() => onShowDoc(d.id)}>
              <span className="ask-found__n">{d.n}</span>
              <span className="ask-found__title">{d.title}</span>
              <span className="ask-found__section">{sectionName(d)}</span>
            </button>
          </li>
        ))}
      </ol>
    )
  }
  if (step === 'answerability') {
    const yes = output.answerability === 'answerable'
    return (
      <div className="try-call__verdict">
        <Tag type={yes ? 'green' : 'purple'} size="md">
          {yes ? 'Answerable' : 'Unanswerable'}
        </Tag>
      </div>
    )
  }
  if (step === 'clarify') {
    const clear = output.clarification.trim().toUpperCase() === 'CLEAR'
    return clear ? (
      <div className="try-call__verdict">
        <Tag type="green" size="md">
          Clear
        </Tag>
      </div>
    ) : (
      <p className="try-call__quote">{output.clarification}</p>
    )
  }
  if (step === 'citations') {
    if (!Array.isArray(output)) return null
    const docs = new Set(output.map((c) => c.citation_doc_id)).size
    return (
      <p className="try-call__note">
        {plural(output.length, 'citation', 'citations')} from {plural(docs, 'passage', 'passages')}
      </p>
    )
  }
  if (step === 'certainty' && typeof output.certainty === 'number') {
    const low = output.certainty < LOW
    return (
      <div className="try-call__verdict">
        <Tag type={low ? 'warm-gray' : 'blue'} size="md">
          {certaintyText(output.certainty)}
        </Tag>
        {low && <span className="try-call__note">Under even odds: read the passages before acting</span>}
      </div>
    )
  }
  if (step === 'faithfulness') {
    const check = sentenceCheck(output)
    if (!check?.claims) return null
    return (
      <div className="try-call__verdict">
        <Tag type={check.flagged.length ? 'warm-gray' : 'green'} size="md">
          {checkText(check)}
        </Tag>
      </div>
    )
  }
  return null
}

const SKIPPED = { switched_off: 'Switched off', retrieval_off: 'Retrieval off', not_served: 'Not in this model' }

// `ended` is why the turn stopped, once it has. An error or Stop ends the turn with no event
// closing the step it was on, so that step says it didn't finish rather than spinning.
function StepRow({ step, state, question, method, picked = false, ended = null, planned = false, onShowDoc }) {
  const cut = ended != null && state?.status === 'running'
  const status = cut ? 'failed' : (state?.status ?? (planned ? 'planned' : 'waiting'))
  const adapter = step.id === 'retrieve' && method ? `${method}, no model call` : step.adapter
  return (
    <li className={`try-call try-call--${status}${picked ? ' try-call--selected' : ''}`} data-step={step.id}>
      <div className="try-call__head">
        <span className="try-call__title">{step.title}</span>
        <span className="try-call__adapter">{adapter}</span>
        <span className="try-call__time">
          {status === 'completed' && state.duration_ms != null ? ms(state.duration_ms) : ''}
          {status === 'skipped' ? (SKIPPED[state.reason] ?? 'Didn’t run') : ''}
        </span>
      </div>
      {status === 'running' && <InlineLoading className="try-call__loading" description="Running…" />}
      {status === 'failed' && (
        <p className="try-call__error">{cut ? ended : (state.message ?? 'This step failed.')}</p>
      )}
      {status === 'completed' && (
        <StepDetail step={step.id} output={state.output} question={question} onShowDoc={onShowDoc} />
      )}
    </li>
  )
}

// A question as a map of its calls to the one model, left to right in the order they run.
// The search between the rewrite and Answerability calls no model, so it sits in the lane
// under the box: the rewritten question drops into it, and the passages it finds rise into
// Answerability. A step the run never reached, or that was off, is off.
export function askFlow(turn, method) {
  const stateFor = (id) => {
    const event = turn?.steps[id]
    if (!event) return turn && !turn.running ? 'off' : 'idle'
    if (event.status === 'running') return turn.running ? 'running' : 'error'
    return { completed: 'done', skipped: 'off' }[event.status] ?? 'error'
  }
  const timeOf = (id) => {
    const event = turn?.steps[id]
    return event?.status === 'completed' && event.duration_ms != null ? ms(event.duration_ms) : null
  }
  const calls = STEPS.filter((step) => step.id !== 'retrieve')
  const steps = calls.map((step, col) => ({
    id: step.id,
    col,
    row: 0,
    inModel: true,
    title: step.adapter.replace(', no adapter', ''),
    note: step.title,
    state: stateFor(step.id),
    time: timeOf(step.id),
  }))
  steps.push({
    id: 'retrieve',
    col: calls.findIndex((step) => step.id === 'rewrite'),
    row: 1,
    span: 2,
    inModel: false,
    title: 'Playbook search',
    note: `${method ?? 'Search'}, no model call`,
    state: stateFor('retrieve'),
    time: timeOf('retrieve'),
  })
  const order = STEPS.map((s) => s.id)
  const side = { retrieve: 'below', answerability: 'above' }
  return {
    direction: 'row',
    cols: calls.length,
    label:
      'Guardian Core checks the question twice and Query Rewrite rewrites it, all on the one ' +
      'model. A search of the playbooks runs outside it, then Answerability, Query ' +
      'Clarification, the base model, Citations, Uncertainty and Hallucination Detection run on the model again.',
    caption:
      'The box is one model. Each call in it switches an adapter on, or none. The search ' +
      'under it calls no model.',
    steps,
    links: order.slice(1).map((id, i) => ({ from: order[i], to: id, side: side[id] ?? 'right' })),
  }
}

// With no turn, how any question runs: the map with nothing run yet, and what each step does.
export default function RunPanel({ turn, method, modelRepo, hubUrl, picked, onPick, onShowDoc, onClose }) {
  const bodyRef = useRef(null)
  useEffect(() => {
    if (picked) bringIntoView(bodyRef.current, `[data-step="${picked}"]`)
  }, [picked])
  return (
    <SidePanel
      where={turn ? 'How it ran' : 'Granite Switch for Security'}
      title={turn ? titleOf(turn.question) : 'How a question runs'}
      wide
      onClose={onClose}
      bodyRef={bodyRef}
    >
      <RunMap
        modelRepo={modelRepo}
        spec={askFlow(turn, method)}
        pickable={turn ? STEPS.filter((s) => turn.steps[s.id]).map((s) => s.id) : []}
        picked={picked}
        onPick={turn ? onPick : undefined}
      />
      <section aria-label="Steps">
        <ul className="try-calls">
          {STEPS.map((step) => (
            <StepRow
              key={step.id}
              step={step}
              state={turn?.steps[step.id]}
              question={turn?.question}
              method={method}
              picked={step.id === picked}
              planned={!turn}
              ended={!turn || turn.running ? null : turn.stopped ? 'Stopped.' : 'Didn’t finish.'}
              onShowDoc={onShowDoc}
            />
          ))}
        </ul>
        <p className="try-footnote">
          {turn
            ? 'Times are each step on this app’s server. '
            : 'Every question runs these in order, and a check that stops it skips the rest. '}
          Finding passages is a search with no model; every other step calls the same model.
          {hubUrl && (
            <>
              {' '}
              Pick adapters of your own in the{' '}
              <a href={hubUrl} target="_blank" rel="noreferrer">
                Switch Adapters Hub
              </a>
              .
            </>
          )}
        </p>
      </section>
    </SidePanel>
  )
}
