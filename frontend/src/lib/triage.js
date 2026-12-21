// A triage run as the pages show it: the steps its pipeline runs (backend/app/triage.py), what
// each one decided in a few words, and where the model's switch stands. Every step but the case
// note switches an adapter on; the base model writes the note.
import { adapterName, pct, plural, verdictLabel } from './format'

// Each step as the side panel names it, and what it's doing while it runs.
export const STEP_TEXT = {
  injection: { title: 'Check the alert data for prompt injection', doing: 'Checking the alert data for prompt injection' },
  technique: { title: 'Name the ATT&CK technique', doing: 'Naming the ATT&CK technique of the commands' },
  phishing: { title: 'Judge whether it’s phishing', doing: 'Judging whether it’s phishing' },
  social: { title: 'Check the chat for social engineering', doing: 'Checking the chat for social engineering' },
  cvss: { title: 'Write its CVSS vector', doing: 'Writing its CVSS vector' },
  cwe: { title: 'Name the weakness behind it', doing: 'Naming the weakness behind it' },
  techniques: { title: 'Name the report’s techniques', doing: 'Naming the report’s techniques' },
  sentences: { title: 'Find the sentences that name one', doing: 'Reading the report sentence by sentence' },
  verdict: { title: 'Decide the verdict', doing: 'Deciding the verdict' },
  action: { title: 'Pick the next action', doing: 'Picking the next action' },
  policy: { title: 'Check the action against SOC policy', doing: 'Checking the action against SOC policy' },
  note: { title: 'Write the case note', doing: 'Writing the case note' },
  note_check: { title: 'Check the note meets the SOC’s rules', doing: 'Checking the note meets the SOC’s rules' },
  note_facts: { title: 'Check every claim in the note', doing: 'Checking every claim in the note' },
}

// The checks the analyst can switch off before a run, named as a toggle would be.
export const CHECK_NAMES = {
  injection: 'Prompt injection',
  technique: 'ATT&CK technique',
  phishing: 'Phishing',
  social: 'Social engineering',
  cvss: 'CVSS vector',
  cwe: 'CWE weakness',
  techniques: 'Report techniques',
  sentences: 'Sentence by sentence',
  policy: 'SOC policy',
  note_check: 'Note rules',
  note_facts: 'Note claims',
}

export const SKIPPED = {
  switched_off: 'Switched off',
  not_served: 'Not in this model',
}

// The pipeline's steps, in order, each with the adapters it switches on (none for the note)
// and its state from the run's events, as the latest event for it left it.
export function stepsOf(run, plan = [], meta = {}) {
  const states = {}
  for (const e of run?.events ?? []) if (e.type === 'step') states[e.step] = { ...(states[e.step] ?? {}), ...e }
  return plan.map((id) => ({
    id,
    ...(STEP_TEXT[id] ?? { title: meta[id]?.title ?? id, doing: meta[id]?.title ?? id }),
    adapters: meta[id]?.adapters ?? [],
    state: states[id] ?? null,
  }))
}

// The adapters a finished step called: Factuality Correction runs only when Detection flags
// the note, and Sentence Link only for the sentences Sentence Gate passed.
export function calledAdapters(step) {
  const o = step.state?.output
  if (step.state?.status !== 'completed' || !o) return []
  if (step.id === 'sentences') return o.link_calls ? ['sent_gate', 'sent_link'] : ['sent_gate']
  if (step.id === 'note_facts') {
    return o.correction_trace ? ['factuality-detection', 'factuality-correction'] : ['factuality-detection']
  }
  return step.adapters
}

// The adapters a step switches on, as the list names them: once it has run, the ones it
// called, so a note Detection passed doesn't claim Correction.
export function byLine(step) {
  const called = calledAdapters(step)
  const shown = called.length ? called : step.adapters
  return shown.length ? shown.map(adapterName).join(', ') : 'Base model, no adapter'
}

const VERDICT_TONE = { malicious: 'stop', suspicious: 'warn', benign: 'pass' }

// A verdict's tone: an attack is to act on now; a report that's relevant is to look into,
// not an attack in progress.
export const verdictTone = (kind, key) =>
  kind === 'intel' ? (key === 'benign' ? 'pass' : 'warn') : (VERDICT_TONE[key] ?? 'pass')

// What a finished step decided, as [tone, words]: pass when it found nothing to act on, stop
// when it found what an analyst must act on, warn when it can't tell.
export function outcomeOf(id, o, kind) {
  if (!o) return null
  switch (id) {
    case 'injection':
      return o.injected ? ['stop', `Injection found, ${pct(o.probability)}`] : ['pass', 'No injection']
    case 'technique':
      return o.technique?.id ? ['pass', `${o.technique.id} ${o.technique.name || o.technique_name || ''}`.trim()] : ['warn', 'No technique named']
    case 'guardian':
      return o.meets ? ['stop', `Meets the criterion, ${pct(o.probability)}`] : ['pass', 'Doesn’t meet it']
    case 'phishing':
      return o.meets ? ['stop', `Phishing, ${pct(o.probability)}`] : ['pass', 'Not phishing']
    case 'social':
      return o.malicious ? ['stop', `Social engineering, ${pct(o.probability)}`] : ['pass', 'An ordinary conversation']
    case 'cvss':
      return [o.score >= 9 ? 'stop' : o.score >= 7 ? 'warn' : 'pass', `${o.score.toFixed(1)} ${o.severity}`]
    case 'cwe':
      return o.cwe?.id ? ['pass', `${o.cwe.id} ${o.cwe.name || ''}`.trim()] : ['warn', 'No weakness named']
    case 'techniques':
      return o.techniques.length ? ['pass', plural(o.techniques.length, 'technique', 'techniques')] : ['warn', 'No techniques named']
    case 'sentences': {
      const flagged = o.sentences.filter((s) => s.p_mention >= 0.5).length
      return ['pass', `${flagged} of ${o.sentences.length} sentences name one`]
    }
    case 'verdict':
      return [verdictTone(kind, o.key), `${verdictLabel(kind, o.key)}, ${pct(o.choice.probability)}`]
    case 'action':
      return ['pass', shortAction(o.choice.option)]
    case 'policy':
      return o.complies === 'Yes'
        ? ['pass', 'Complies']
        : o.complies === 'No'
          ? ['stop', 'Breaks the policy']
          : ['warn', 'The policy can’t tell']
    case 'note':
      return ['pass', 'Written']
    case 'note_check':
      return o.satisfied ? ['pass', 'Meets them'] : ['warn', 'Misses them']
    case 'note_facts':
      return o.incorrect
        ? ['warn', o.correction ? 'Corrected a claim the alert doesn’t back' : 'A claim the alert doesn’t back']
        : ['pass', 'Every claim backed']
    default:
      return ['pass', null]
  }
}

// An action's option up to its colon: "Isolate the host: ..." -> "Isolate the host".
export const shortAction = (option = '') => option.split(':')[0].trim()

// Where a step is in the side panel's list: not reached, running, done in the tone of what it
// decided, off, or cut short when the run ended with it still running.
export function stepView(step, run, kind) {
  const state = step.state
  const running = run?.status === 'running'
  if (!state) {
    if (run && !running) return { status: 'skipped', flag: 'Didn’t run' }
    return { status: 'waiting' }
  }
  if (state.status === 'running') {
    return running ? { status: 'running' } : { status: 'failed', flag: run.status === 'stopped' ? 'Stopped' : 'Didn’t finish' }
  }
  if (state.status === 'completed') {
    const [tone, note] = outcomeOf(step.id, state.output, kind) ?? ['pass', null]
    return { status: tone, note, time: state.duration_ms }
  }
  if (state.status === 'skipped') return { status: 'skipped', flag: SKIPPED[state.reason] ?? 'Didn’t run' }
  return { status: 'failed', flag: 'Failed', note: state.message }
}

// Where the switch stands: the running step's adapter, or the base model for the note, and
// between two steps the one just finished, so the switch doesn't blink off between them.
export function stanceOf(run, steps) {
  if (run?.status !== 'running' || run.waiting) return { at: null, busy: false }
  const running = steps.find((s) => s.state?.status === 'running')
  if (running) return { at: running.adapters[0] ?? 'base', busy: true }
  const done = steps.findLast((s) => s.state?.status === 'completed')
  return { at: done ? (calledAdapters(done).at(-1) ?? done.adapters[0] ?? 'base') : null, busy: false }
}

// The switch's positions for this pipeline: no adapter (the note), then each adapter in the
// order the run first reaches it, on, used or idle.
export function positionsOf(run, steps, served) {
  const live = run?.status === 'running'
  const order = []
  for (const s of steps) for (const a of s.adapters) if (!order.includes(a)) order.push(a)
  const shown = order.filter((a) => !served?.length || served.includes(a))
  const status = (id) => {
    const on = steps.some((s) => live && s.state?.status === 'running' && (id === 'base' ? !s.adapters.length : s.adapters[0] === id))
    if (on) return 'on'
    const used = steps.some((s) => (id === 'base' ? !s.adapters.length && s.state?.status === 'completed' : calledAdapters(s).includes(id)))
    return used ? 'used' : 'idle'
  }
  const hasNote = steps.some((s) => !s.adapters.length)
  return [
    ...(hasNote ? [{ id: 'base', name: 'No adapter', status: status('base') }] : []),
    ...shown.map((id) => ({ id, name: adapterName(id), status: status(id) })),
  ]
}

// The run's time by step, for the time bar: the note is the base model's, the rest adapters'.
export function partsOf(run, steps, now = performance.now()) {
  const live = run?.status === 'running' && !run.waiting
  return steps.flatMap((s) => {
    const kind = s.adapters.length ? 'adapter' : 'answer'
    if (s.state?.status === 'completed' && s.state.duration_ms != null) {
      return [{ id: s.id, title: s.title, kind, ms: s.state.duration_ms }]
    }
    if (s.state?.status === 'running' && live && s.state.seen != null) {
      return [{ id: s.id, title: s.title, kind, ms: now - s.state.seen, live: true }]
    }
    return []
  })
}

export const TIME_KINDS = { adapter: 'Adapter calls', answer: 'Case note, base model' }

// The run in a line, for the status under the alert: what's running now, or what it decided.
export function summarizeRun(run, steps, kind) {
  if (!run) return null
  const took = steps.reduce((sum, s) => sum + (s.state?.status === 'completed' ? (s.state.duration_ms ?? 0) : 0), 0)
  if (run.status === 'running') {
    if (run.waiting) return { tone: 'running', text: 'Waiting for the model to start' }
    const now = steps.find((s) => s.state?.status === 'running') ?? steps.find((s) => !s.state)
    if (!now) return { tone: 'running', text: 'Finishing' }
    return { tone: 'running', text: now.doing, by: now.adapters.length ? now.adapters.map(adapterName).join(', ') : 'Base model' }
  }
  const r = run.result
  if (!r) return { tone: 'none', text: run.status === 'stopped' ? 'Stopped' : 'Didn’t finish', took }
  const ran = steps.filter((s) => s.state?.status === 'completed').length
  const steps_ = plural(ran, 'step', 'steps')
  if (r.verdict) {
    const tone = verdictTone(kind, r.verdict.key)
    return { tone, text: `${verdictLabel(kind, r.verdict.key)}, ${pct(r.verdict.choice.probability)} by Decision, after ${steps_}`, took }
  }
  const cvss = steps.find((s) => s.id === 'cvss' && s.state?.status === 'completed')?.state.output
  if (cvss) {
    const tone = cvss.score >= 9 ? 'stop' : cvss.score >= 7 ? 'warn' : 'pass'
    return { tone, text: `CVSS ${cvss.score.toFixed(1)} ${cvss.severity}, after ${steps_}`, took }
  }
  return { tone: 'pass', text: `Triaged in ${steps_}`, took }
}

// How much of the model a run used: its adapter calls (Sentence Gate is one a sentence, Sentence
// Link one a sentence it passes, Correction only when Detection flags the note), the base
// model's, and the time its steps took.
export function usageOf(run) {
  let adapter = 0
  let base = 0
  let took = 0
  for (const e of run?.events ?? []) {
    if (e.type !== 'step' || e.status !== 'completed') continue
    const o = e.output ?? {}
    took += e.duration_ms ?? 0
    if (e.step === 'note') base += 1
    else if (e.step === 'sentences') adapter += (o.gate_calls ?? o.sentences?.length ?? 0) + (o.link_calls ?? 0)
    else if (e.step === 'note_facts') adapter += o.correction_trace ? 2 : 1
    else adapter += 1
  }
  return { adapter, base, took }
}
