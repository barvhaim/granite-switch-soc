import { useEffect, useMemo, useRef, useState } from 'react'
import { Button } from '@carbon/react'
import { Send, StopFilledAlt } from '@carbon/icons-react'
import ReactMarkdown from 'react-markdown'
import remarkGfm from 'remark-gfm'
import { ask, followups, getAlert } from '../lib/api.js'
import { useStore } from '../lib/store.jsx'
import { Prob, Spinner, Token } from '../components/bits.jsx'

// The playbook assistant: the RAG workflow of granite-switch-for-security on this
// checkpoint. Guardian checks the question, Query Rewrite makes it stand alone, the search
// finds playbook passages, Answerability and Query Clarification check them, the base model
// answers, Citations ties each sentence to a passage, and Uncertainty and Hallucination
// Detection rate it.

const STEP_ADAPTER = {
  harm: 'guardian-core',
  scope: 'guardian-core',
  rewrite: 'query_rewrite',
  retrieve: null,
  answerability: 'answerability',
  clarify: 'query_clarification',
  answer: null,
  citations: 'citations',
  certainty: 'uncertainty',
  faithfulness: 'hallucination_detection',
}
const STEP_LABEL = {
  harm: 'Harm',
  scope: 'Scope',
  rewrite: 'Rewrite',
  retrieve: 'Search',
  answerability: 'Answerability',
  clarify: 'Clarification',
  answer: 'Answer',
  citations: 'Citations',
  certainty: 'Certainty',
  faithfulness: 'Faithfulness',
}

function fold(events) {
  const steps = {}
  let result = null
  for (const e of events) {
    if (e.type === 'step') steps[e.step] = { ...(steps[e.step] || {}), ...e }
    if (e.type === 'result') result = e
  }
  return { steps, result }
}

// The answer with a marker after each cited span, numbered by passage.
function Cited({ text, citations, documents, sentences }) {
  const number = Object.fromEntries((documents || []).map((d) => [d.id, d.n]))
  const marks = {}
  for (const c of citations || []) {
    const n = number[c.citation_doc_id]
    if (!n) continue
    ;(marks[c.response_end] ||= new Set()).add(n)
  }
  const unfaithful = (sentences || []).filter((s) => s.faithfulness === 'unfaithful')
  const cuts = [...new Set([0, text.length, ...Object.keys(marks).map(Number), ...unfaithful.flatMap((s) => [s.response_begin, s.response_end])])]
    .filter((x) => x >= 0 && x <= text.length)
    .sort((a, b) => a - b)
  const parts = []
  for (let i = 0; i < cuts.length - 1; i += 1) {
    const [a, b] = [cuts[i], cuts[i + 1]]
    const bad = unfaithful.some((s) => s.response_begin <= a && b <= s.response_end)
    parts.push(
      <span key={a} className={bad ? 'unbacked' : undefined} title={bad ? 'Hallucination Detection: not backed by the passages' : undefined}>
        {text.slice(a, b)}
      </span>,
    )
    if (marks[b]) {
      parts.push(
        <sup key={`m${b}`} className="cite">
          {[...marks[b]].sort().map((n) => (
            <a key={n} href={`#passage-${n}`}>
              {n}
            </a>
          ))}
        </sup>,
      )
    }
  }
  return <p className="answer">{parts}</p>
}

function Turn({ turn, onFollow }) {
  const { steps, result } = useMemo(() => fold(turn.events), [turn.events])
  const order = Object.keys(STEP_LABEL)
  const sentences = steps.faithfulness?.output
  const backed = sentences ? sentences.filter((s) => s.faithfulness === 'faithful').length : null
  return (
    <li className="turn">
      <p className="turn__q">{turn.question}</p>
      <ol className="ask-steps" aria-label="Steps">
        {order.map((name) => {
          const s = steps[name]
          if (!s) return null
          return (
            <li key={name} className={`ask-step is-${s.status}`} title={s.message || s.reason || ''}>
              {STEP_ADAPTER[name] ? <Token name={STEP_ADAPTER[name]} live={s.status === 'running'} /> : <Token live={s.status === 'running'} />}
              <span>{STEP_LABEL[name]}</span>
            </li>
          )
        })}
      </ol>
      {turn.waiting && <p className="banner">The endpoint is starting up.</p>}
      {turn.error && <p className="banner banner--danger">{turn.error}</p>}
      {!result && !turn.error && turn.status === 'running' && <Spinner label="Working through the checks" />}
      {result && (
        <div className={`reply reply--${result.state}`}>
          {result.rewritten && result.rewritten !== turn.question && (
            <p className="step__detail">Rewritten as: {result.rewritten}</p>
          )}
          {result.state === 'done' ? (
            <Cited text={result.reply} citations={result.citations} documents={result.documents} sentences={sentences} />
          ) : (
            <p className="answer">{result.reply}</p>
          )}
          <div className="reply__rates">
            {typeof result.certainty === 'number' && <Prob p={result.certainty} label="Certainty" tone="accent" />}
            {backed !== null && (
              <p className="step__detail">
                Hallucination Detection: {backed} of {sentences.length} sentences backed by the passages.
              </p>
            )}
          </div>
          {result.documents?.length > 0 && (
            <details className="fold">
              <summary>{result.documents.length} playbook passages</summary>
              <ol className="passages">
                {result.documents.map((d) => (
                  <li key={d.id} id={`passage-${d.n}`}>
                    <p className="passages__head">
                      <span className="passages__n">{d.n}</span> {d.title}: {d.section}
                    </p>
                    <div className="md">
                      <ReactMarkdown remarkPlugins={[remarkGfm]}>{d.raw}</ReactMarkdown>
                    </div>
                  </li>
                ))}
              </ol>
            </details>
          )}
        </div>
      )}
      {turn.suggestions?.length > 0 && (
        <div className="suggest">
          {turn.suggestions.map((q) => (
            <button key={q} type="button" className="chip" onClick={() => onFollow(q)}>
              {q}
            </button>
          ))}
        </div>
      )}
    </li>
  )
}

export default function Ask({ about }) {
  const { config } = useStore()
  const [turns, setTurns] = useState([])
  const [draft, setDraft] = useState('')
  const [context, setContext] = useState(null)
  const controller = useRef(null)
  const running = turns.some((t) => t.status === 'running')

  // Asked from an alert: the conversation opens with the alert, so Query Rewrite can make a
  // short question about it stand on its own.
  useEffect(() => {
    if (!about) return
    getAlert(about).then((a) => {
      setContext(a)
      // Lower the title's first letter for the sentence, unless it starts an acronym (LSASS).
      const t = /^[A-Z][a-z]/.test(a.title) ? a.title.charAt(0).toLowerCase() + a.title.slice(1) : a.title
      setDraft(`How do I investigate ${t}?`)
    })
  }, [about])

  const history = () => {
    const h = []
    if (context) {
      h.push({ role: 'user', content: `I'm triaging alert ${context.id}: ${context.title}. ${context.summary}` })
      h.push({ role: 'assistant', content: `Alert ${context.id} on ${Object.values(context.entity || {})[0] || 'the asset'}: ${context.summary}` })
    }
    for (const t of turns) {
      const r = fold(t.events).result
      if (r?.reply) h.push({ role: 'user', content: t.question }, { role: 'assistant', content: r.reply })
    }
    return h.slice(-10)
  }

  const send = async (question) => {
    const q = question.trim()
    if (!q || running) return
    const id = Date.now()
    const c = new AbortController()
    controller.current = c
    const patch = (fn) => setTurns((all) => all.map((t) => (t.id === id ? fn(t) : t)))
    const events = []
    setTurns((all) => [...all, { id, question: q, events: [], status: 'running' }])
    setDraft('')
    try {
      await ask({
        question: q,
        history: history(),
        signal: c.signal,
        onEvent: (e) => {
          if (e.type === 'starting') patch((t) => ({ ...t, waiting: true }))
          else if (e.type === 'error') patch((t) => ({ ...t, error: e.message }))
          else {
            events.push(e)
            patch((t) => ({ ...t, waiting: false, events: [...t.events, e] }))
          }
        },
      })
      patch((t) => ({ ...t, status: 'done' }))
    } catch (e) {
      const stopped = e.name === 'AbortError'
      patch((t) => ({ ...t, status: stopped ? 'stopped' : 'error', error: stopped ? 'Stopped.' : e.message }))
      return
    }
    // Questions to offer next, each one Answerability lets through.
    const r = fold(events).result
    if (r && (r.state === 'done' || r.state === 'unanswerable') && r.documents?.length) {
      const cited = [...new Set((r.citations || []).map((x) => x.citation_doc_id))]
      const passages = (r.state === 'done' && cited.length ? cited : r.documents.map((d) => d.id)).slice(0, 8)
      const f = await followups({ question: q, kind: r.state === 'done' ? 'next' : 'closer', answer: r.reply, passages })
      patch((t) => ({ ...t, suggestions: f.questions }))
    }
  }

  return (
    <div className="ask">
      <header className="page-head">
        <h1>Ask the playbooks</h1>
        <p className="page-head__line">
          {config ? `${config.corpus.playbooks} investigation playbooks, searched with ${config.retrieval.method}. ` : ''}
          Every check around the answer is an adapter on the same model as the triage.
        </p>
        {context && (
          <p className="banner">
            About {context.id}: {context.title}
          </p>
        )}
      </header>
      <ol className="thread">
        {turns.map((t) => (
          <Turn key={t.id} turn={t} onFollow={send} />
        ))}
      </ol>
      {!turns.length && (
        <div className="suggest">
          {['How do I detect LSASS dumping with comsvcs.dll?', 'Which logs show OAuth device-code phishing?', 'How do I hunt for a pwn request in GitHub Actions?'].map((q) => (
            <button key={q} type="button" className="chip" onClick={() => send(q)} disabled={!config?.model_enabled}>
              {q}
            </button>
          ))}
        </div>
      )}
      <form
        className="composer"
        onSubmit={(e) => {
          e.preventDefault()
          send(draft)
        }}
      >
        <label className="sr-only" htmlFor="question">
          Your question
        </label>
        <textarea
          id="question"
          rows={2}
          value={draft}
          placeholder="Ask how to investigate, detect or respond to something"
          onChange={(e) => setDraft(e.target.value)}
          onKeyDown={(e) => {
            if (e.key === 'Enter' && !e.shiftKey) {
              e.preventDefault()
              send(draft)
            }
          }}
        />
        {running ? (
          <Button kind="secondary" size="md" renderIcon={StopFilledAlt} onClick={() => controller.current?.abort()}>
            Stop
          </Button>
        ) : (
          <Button type="submit" kind="primary" size="md" renderIcon={Send} disabled={!draft.trim() || !config?.model_enabled}>
            Ask
          </Button>
        )}
      </form>
    </div>
  )
}
