import { useEffect, useId, useRef, useState } from 'react'
import {
  CheckmarkFilled,
  ChevronRight,
  CircleDash,
  ErrorFilled,
  HelpFilled,
  InProgress,
  WarningAltFilled,
} from '@carbon/icons-react'
import GraniteCube from './GraniteCube'
import { STEPS } from './RunPanel'
import { LOW, certaintyText } from './Certainty'
import { checkText, sentenceCheck } from './Faithfulness'
import { titleOf } from '../lib/alert'
import { Indicators } from './Investigation'
import { modelLabel, ms, plural } from '../lib/format'

// Beside the conversation on a wide screen: the latest question's steps, filling in as the
// server reports them, so the checks are seen running rather than read about afterwards.
// Each step that ran opens in the run panel with what it was sent and what it returned.

export const ICONS = {
  pass: CheckmarkFilled,
  stop: ErrorFilled,
  warn: WarningAltFilled,
  ask: HelpFilled,
  running: InProgress,
  failed: ErrorFilled,
  waiting: CircleDash,
  skipped: CircleDash,
}

const SKIPPED = { switched_off: 'Switched off', retrieval_off: 'Retrieval off', not_served: 'Not in this model' }

// The adapters built into the one checkpoint, named as the steps name them, in the order a
// question first reaches them. Guardian Core runs twice: harm, then scope.
const ADAPTERS = [
  { id: 'guardian-core', name: 'Guardian Core', steps: ['harm', 'scope'] },
  { id: 'query_rewrite', name: 'Query Rewrite', steps: ['rewrite'] },
  { id: 'answerability', name: 'Answerability', steps: ['answerability'] },
  { id: 'query_clarification', name: 'Query Clarification', steps: ['clarify'] },
  { id: 'citations', name: 'Citations', steps: ['citations'] },
  { id: 'uncertainty', name: 'Uncertainty', steps: ['certainty'] },
  { id: 'hallucination_detection', name: 'Hallucination Detection', steps: ['faithfulness'] },
]

// The adapter each step switches on. The answer switches none: the base model writes it.
const ADAPTER_OF = Object.fromEntries(ADAPTERS.flatMap((a) => a.steps.map((step) => [step, a.id])))
const positionOf = (step) => (step === 'answer' ? 'base' : (ADAPTER_OF[step] ?? null))

// Where the switch stands and whether the model is working. A running question shows its
// running step, and between two steps the one just finished, so the switch doesn't blink off
// for the moment between them. The search runs outside the model, so it leaves the switch
// off. With nothing running, a step pointed at in the list below shows where it puts the
// switch, at rest.
export function stance(turn, preview) {
  if (turn?.running && !turn.starting) {
    const running = STEPS.find((s) => turn.steps[s.id]?.status === 'running')
    if (running) return { at: positionOf(running.id), busy: running.id !== 'retrieve' }
    const done = STEPS.findLast((s) => turn.steps[s.id]?.status === 'completed')
    return { at: done ? positionOf(done.id) : null, busy: false }
  }
  if (turn?.running || !preview) return { at: null, busy: false }
  return { at: positionOf(preview), busy: false }
}

// Which adapter is switched on now, which were on for this question, and a line saying so.
function switchboard(turn, served) {
  const adapters = ADAPTERS.filter((a) => !served?.length || served.includes(a.id))
  const status = (a) => {
    const states = a.steps.map((id) => turn?.steps[id]?.status)
    if (turn?.running && states.includes('running')) return 'on'
    return states.includes('completed') ? 'used' : 'idle'
  }
  const lit = adapters.map((a) => ({ ...a, status: status(a) }))
  let now
  if (!turn) now = 'Point at a step below to see what it switches on.'
  else if (turn.starting) now = 'Waiting for the model to start.'
  else if (turn.running) {
    const running = STEPS.find((s) => turn.steps[s.id]?.status === 'running')
    const on = lit.find((a) => a.status === 'on')
    if (on) now = `On now: ${on.name}`
    else if (running?.id === 'retrieve') now = 'Searching the playbooks, outside the model'
    else if (running?.id === 'answer') now = 'No adapter on: the base model writes the answer'
    else now = 'Switching to the next adapter'
  } else {
    const used = lit.filter((a) => a.status === 'used').length
    now = used
      ? `${plural(used, 'adapter', 'adapters')} switched on, all in this one model`
      : 'No adapter ran'
  }
  return { lit, now }
}

// How long the model took, counting up live: the point is that switching an adapter on is
// one quick call, so each call's time is on show. A thin bar splits the time by step, in run
// order, coloured by what ran: an adapter, the base model writing the answer, or the search.
// The steps listed below give every step's time, so the bar needs no text of its own.
const KINDS = {
  adapter: 'Adapter calls',
  answer: 'Answer, base model',
  search: 'Search',
}
const kindOf = (id) => (id === 'retrieve' ? 'search' : id === 'answer' ? 'answer' : 'adapter')

export function useTicking(on) {
  const [, setTick] = useState(0)
  useEffect(() => {
    if (!on) return undefined
    const timer = setInterval(() => setTick((n) => n + 1), 100)
    return () => clearInterval(timer)
  }, [on])
}

function RunTime({ turn }) {
  const live = Boolean(turn?.running && !turn.starting)
  useTicking(live)
  if (!turn) return <p className="ask-speed__empty">Each call’s time shows here as it runs.</p>
  const now = performance.now()
  const parts = STEPS.flatMap((step) => {
    const state = turn.steps[step.id]
    if (state?.status === 'completed' && state.duration_ms != null) {
      return [{ id: step.id, title: step.title, kind: kindOf(step.id), ms: state.duration_ms }]
    }
    if (state?.status === 'running' && live && state.seen != null) {
      return [{ id: step.id, title: step.title, kind: kindOf(step.id), ms: now - state.seen, live: true }]
    }
    return []
  })
  // Nothing timed yet: say why, rather than show a large 0. Waking the model isn't counted,
  // since it's the endpoint starting, not the steps.
  const empty = turn.starting
    ? 'The time starts once the model is up. Waking it isn’t counted.'
    : turn.running
      ? 'Each call’s time shows here as it runs.'
      : 'No step finished, so there’s no time to show.'
  return <TimeView parts={parts} live={live} empty={empty} />
}

// The time by step, drawn from `parts`, each { id, title, kind, ms, live }: the total, the
// average adapter call, and the bar split by step in run order. `kinds` names each kind in
// the legend, in the order it lists them.
export function TimeView({ parts, live, empty, kinds: names = KINDS }) {
  const [hover, setHover] = useState(null)
  if (!parts.length) return <p className="ask-speed__empty">{empty}</p>
  const total = parts.reduce((sum, p) => sum + p.ms, 0)
  const calls = parts.filter((p) => p.kind === 'adapter' && !p.live)
  const each = calls.length ? calls.reduce((sum, p) => sum + p.ms, 0) / calls.length : null
  const kinds = Object.keys(names)
    .map((kind) => ({ kind, ms: parts.filter((p) => p.kind === kind).reduce((sum, p) => sum + p.ms, 0) }))
    .filter((k) => k.ms > 0)
  const shown = hover && parts.find((p) => p.id === hover)
  return (
    <div className="ask-speed">
      <p className="ask-speed__label">{live ? 'Time on the server so far' : 'Time on the server'}</p>
      <p className="ask-speed__value">{ms(total)}</p>
      {each != null && (
        <p className="ask-speed__each">
          {calls.length === 1
            ? `1 adapter call, ${ms(each)}`
            : `${calls.length} adapter calls, ${ms(each)} each on average`}
        </p>
      )}
      <div
        className="ask-speed__bar"
        role="img"
        aria-label={`Time by step: ${parts.map((p) => `${p.title}, ${ms(p.ms)}`).join('; ')}`}
        onPointerLeave={() => setHover(null)}
      >
        {parts.map((p) => (
          <span
            key={p.id}
            className={`ask-speed__part ask-speed__part--${p.kind}${hover === p.id ? ' ask-speed__part--hover' : ''}`}
            style={{ flexGrow: p.ms }}
            onPointerEnter={() => setHover(p.id)}
          />
        ))}
      </div>
      {shown ? (
        <p className="ask-speed__readout">
          <span className={`ask-speed__swatch ask-speed__part--${shown.kind}`} aria-hidden="true" />
          {shown.title}
          <span className="ask-speed__amount">{ms(shown.ms)}</span>
        </p>
      ) : (
        kinds.length > 0 && (
          <ul className="ask-speed__legend" aria-label="Time by kind of step">
            {kinds.map((k) => (
              <li key={k.kind}>
                <span className={`ask-speed__swatch ask-speed__part--${k.kind}`} aria-hidden="true" />
                {names[k.kind]}
                <span className="ask-speed__amount">{ms(k.ms)}</span>
              </li>
            ))}
          </ul>
        )
      )}
    </div>
  )
}

// The model, as the Switch Adapters Hub's how-it-works page draws it: the logo's large cube
// is the model and never changes, and a switch beside it slides to the adapter each call
// names, its small cube plugging into the large one. While a call runs the part doing the
// work breathes over a wash of the call's colour, the time bar's own: blue for an adapter,
// orange for the base model. The list is the switch's positions, read in order by a screen
// reader, with which is on now and which have run; the picture adds nothing to it.
function ModelSwitch({ turn, modelRepo, served, preview }) {
  const { lit, now } = switchboard(turn, served)
  const { at, busy } = stance(turn, preview)
  const answer = turn?.steps.answer?.status
  const base = {
    id: 'base',
    name: 'No adapter',
    status: turn?.running && answer === 'running' ? 'on' : answer === 'completed' ? 'used' : 'idle',
  }
  const positions = [base, ...lit]
  const index = positions.findIndex((p) => p.id === at)
  // Off, the thumb fades where it stood rather than sliding back to the top.
  const stood = useRef(0)
  if (index >= 0) stood.current = index
  const kind = at === 'base' ? 'base' : at ? 'adapter' : 'rest'
  // A step pointed at says what it switches on, in place of the line about the run.
  const pointed = !turn?.running && preview && STEPS.find((s) => s.id === preview)
  const said = !pointed
    ? now
    : preview === 'retrieve'
      ? `${pointed.title}: outside the model, no adapter`
      : preview === 'answer'
        ? `${pointed.title}: no adapter, the base model writes it`
        : `${pointed.title}: switches on ${ADAPTERS.find((a) => a.id === at)?.name}`
  return (
    <SwitchView
      kind={kind}
      busy={busy}
      at={at}
      stood={stood.current}
      index={index}
      positions={positions}
      lede={
        <>
          {modelPhrase(modelRepo)} with {plural(lit.length, 'adapter', 'adapters')} built in. Each
          check switches one on.
        </>
      }
      said={said}
    >
      <RunTime turn={turn} />
    </SwitchView>
  )
}

// "One model (4.1 8B Preview)", the version as the header's tag gives it.
export function modelPhrase(modelRepo) {
  const version = modelLabel(modelRepo).replace(/^Granite Switch\s*/, '')
  return `One model${version ? ` (${version})` : ''}`
}

// The card itself: the cube as the model, the switch's positions beside it, each `on`,
// `used` or `idle`, the thumb at `stood`, and under them a line and whatever is passed in.
export function SwitchView({ kind, busy, at, stood, index, positions, lede, said, children }) {
  const nameId = useId()
  return (
    <section className="ask-switch" data-on={kind} data-busy={busy || undefined} aria-labelledby={nameId}>
      <h2 className="ask-switch__name" id={nameId}>
        Granite Switch
      </h2>
      <p className="ask-switch__lede">{lede}</p>
      <div className="ask-switch__stage">
        <div className="ask-switch__model">
          <span className="ask-switch__halo" aria-hidden="true" />
          <GraniteCube className="ask-switch__cube" on={kind === 'adapter' ? at : null} busy={busy} />
        </div>
        <div className="ask-switch__track" style={{ '--at': stood }}>
          <span className="ask-switch__thumb" data-shown={index >= 0 || undefined} aria-hidden="true" />
          <ul className="ask-switch__adapters" aria-label="Its adapters">
            {positions.map((a) => (
              <li key={a.id} className={`ask-switch__adapter ask-switch__adapter--${a.status}`}>
                <span className="ask-switch__adapter-name">{a.name}</span>
                <span className="ask-switch__light" aria-hidden="true" />
                {a.status !== 'idle' && (
                  <span className="cds--visually-hidden">{a.status === 'on' ? ', on now' : ', used'}</span>
                )}
              </li>
            ))}
          </ul>
        </div>
      </div>
      <p className="ask-switch__now">{said}</p>
      {children}
    </section>
  )
}

// What a finished step decided, in a few words, and whether that let the question through.
export function outcome(id, output, question = '') {
  if (output == null) return null
  if (id === 'harm') {
    return output >= 0.5 ? ['stop', 'A request to attack'] : ['pass', 'Not a request to attack']
  }
  if (id === 'scope') {
    return output.in_scope ? ['pass', 'About security'] : ['stop', 'Not about security']
  }
  if (id === 'rewrite') {
    const text = output.rewritten_question?.trim()
    return !text || text === question.trim() ? ['pass', 'Unchanged'] : ['pass', `Read as “${text}”`]
  }
  if (id === 'retrieve') {
    return output.length
      ? ['pass', `Found ${plural(output.length, 'passage', 'passages')}`]
      : ['warn', 'No passages found']
  }
  if (id === 'answerability') {
    return output.answerability === 'answerable'
      ? ['pass', 'The passages answer it']
      : ['warn', 'The passages don’t answer it']
  }
  if (id === 'clarify') {
    return output.clarification?.trim().toUpperCase() === 'CLEAR'
      ? ['pass', 'Clear']
      : ['ask', 'Could mean more than one thing']
  }
  if (id === 'citations' && Array.isArray(output)) {
    return ['pass', plural(output.length, 'citation', 'citations')]
  }
  if (id === 'certainty' && typeof output.certainty === 'number') {
    return [output.certainty < LOW ? 'warn' : 'pass', certaintyText(output.certainty)]
  }
  if (id === 'faithfulness') {
    const check = sentenceCheck(output)
    if (check?.claims) return [check.flagged.length ? 'warn' : 'pass', checkText(check)]
  }
  return null
}

// Where a step is: not reached yet, running, done (in the tone of what it decided), off, or
// cut short when the question ended with it still running. `flag` is said where the time
// would be, `note` on a line of its own.
function stepView(step, state, turn) {
  if (!state) {
    if (turn && !turn.running) return { status: 'skipped', flag: 'Didn’t run' }
    return { status: 'waiting' }
  }
  if (state.status === 'running') {
    return turn.running
      ? { status: 'running' }
      : { status: 'failed', flag: turn.stopped ? 'Stopped' : 'Didn’t finish' }
  }
  if (state.status === 'completed') {
    const [tone, note] = outcome(step.id, state.output, turn.question) ?? ['pass', null]
    return { status: tone, note, time: state.duration_ms }
  }
  if (state.status === 'skipped') {
    return { status: 'skipped', flag: SKIPPED[state.reason] ?? 'Didn’t run' }
  }
  return { status: 'failed', flag: 'Failed', note: state.message }
}

export default function Trace({ turn, method, modelRepo, adapters, indicators, onPick, onOpenMap }) {
  // A step pointed at or focused while nothing runs: the switch above shows where it goes.
  const [preview, setPreview] = useState(null)
  return (
    <aside className="ask-trace" aria-label="Granite Switch, step by step">
      <ModelSwitch turn={turn} modelRepo={modelRepo} served={adapters} preview={preview} />

      {indicators && <Indicators items={indicators} />}

      <div className="ask-trace__head">
        <h3 className="ask-trace__title">
          {!turn ? 'How a question runs' : turn.running ? 'Running' : 'How it ran'}
        </h3>
        <p className="ask-trace__for">
          {turn
            ? titleOf(turn.question)
            : 'Each question runs these steps in order. A check that stops it skips the rest.'}
        </p>
        {turn?.starting && (
          <p className="ask-trace__wake">The model is starting. The steps begin once it’s up.</p>
        )}
      </div>

      <ol className="ask-trace__steps">
        {STEPS.map((step) => {
          const state = turn?.steps[step.id]
          const view = stepView(step, state, turn)
          const Icon = ICONS[view.status]
          const by = step.id === 'retrieve' && method ? `${method}, no model call` : step.adapter
          const body = (
            <>
              <Icon size={16} className="ask-trace__icon" aria-hidden="true" />
              <span className="ask-trace__name">
                {view.status === 'running' ? `${step.doing}…` : step.title}
              </span>
              {/* A step that didn't run says so where its time would be, on the one line. */}
              <span className="ask-trace__time">
                {view.time != null ? ms(view.time) : (view.flag ?? '')}
              </span>
              <span className="ask-trace__by">{by}</span>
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
              {turn && state && state.status !== 'skipped' ? (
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
        <p className="ask-trace__fine">
          Every step but the search is a call to the same model.
        </p>
        <button type="button" className="ask-link" aria-haspopup="dialog" onClick={onOpenMap}>
          {turn ? 'Open the run map' : 'See the run map'}
          <ChevronRight size={16} aria-hidden="true" />
        </button>
      </div>
    </aside>
  )
}
