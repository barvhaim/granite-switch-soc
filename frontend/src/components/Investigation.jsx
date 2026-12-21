import { useEffect, useId, useState } from 'react'
import { Button, IconButton } from '@carbon/react'
import { Checkmark, Copy, Launch, Renew } from '@carbon/icons-react'
import { answerText } from './Answer'
import { kindOf } from './Decorator'
import { agentName, plural } from '../lib/format'
import { titleOf } from '../lib/alert'

// A conversation as a security product holds it: an investigation, named by the question
// that opened it, with when it opened, which specialists' playbooks it drew on, the
// indicators it named, and a case note to carry it into a ticket.

// Replies the model wrote. A stop is this app's fixed text, so it names nothing.
const WRITTEN = new Set(['done', 'needs_clarification', 'ungrounded'])

// The indicators in text: its `code` spans, and outside them each word, as an alert or a
// log line names them, that is one of the decorator's kinds, as { type, value, href }.
// A word loses the punctuation a sentence puts around it.
export function indicatorsIn(text = '') {
  const found = []
  const add = (raw) => {
    const value = raw.trim()
    const kind = value && kindOf(value)
    if (kind) found.push({ type: kind.type, value, href: kind.href?.(value) })
  }
  text.split(/`([^`\n]+)`/).forEach((part, i) => {
    if (i % 2) return add(part)
    for (const word of part.split(/[\s"'(),;=<>]+/)) add(word.replace(/^[[{]+|[.,:;!?\]}]+$/g, ''))
  })
  return found
}

// Every indicator the investigation's questions and answers name, once each, in the order
// first named. A file named by its path isn't listed again by its name alone.
export function indicatorsOf(turns) {
  const seen = new Map()
  for (const turn of turns) {
    const texts = [turn.question, WRITTEN.has(turn.result?.state) ? turn.result.reply : '']
    for (const item of texts.flatMap(indicatorsIn)) {
      const key = `${item.type}:${item.value.toLowerCase()}`
      if (!seen.has(key)) seen.set(key, item)
    }
  }
  const items = [...seen.values()]
  const pathed = new Set(
    items.filter((i) => i.type === 'File' && /[\\/]/.test(i.value)).map((i) => baseName(i.value)),
  )
  return items.filter((i) => i.type !== 'File' || /[\\/]/.test(i.value) || !pathed.has(i.value.toLowerCase()))
}

const baseName = (path) => path.split(/[\\/]/).pop().toLowerCase()

const cited = (turn) => {
  const ids = new Set((turn.result?.citations ?? []).map((c) => String(c.citation_doc_id)))
  return (turn.result?.documents ?? []).filter((d) => ids.has(String(d.id)))
}

// The specialists whose playbooks the answers cite, most cited first.
export function specialistsOf(turns) {
  const counts = new Map()
  for (const doc of turns.flatMap(cited)) counts.set(doc.agent, (counts.get(doc.agent) ?? 0) + 1)
  return [...counts.entries()].sort((a, b) => b[1] - a[1]).map(([agent]) => agentName(agent))
}

const opened = (at) =>
  new Date(at).toLocaleString([], { dateStyle: 'medium', timeStyle: 'short' })

// In the bar, an investigation opened today needs only its time.
const openedShort = (at, now = new Date()) => {
  const d = new Date(at)
  return d.toDateString() === now.toDateString()
    ? d.toLocaleTimeString([], { timeStyle: 'short' })
    : opened(at)
}

// The whole investigation as text for a ticket: its name and when it opened, each question
// with its answer and sources, then its indicators.
export function caseNote(turns, origin = window.location.origin) {
  const answered = turns.filter((t) => t.result)
  const indicators = indicatorsOf(turns)
  return [
    `Investigation: ${titleOf(turns[0]?.question)}`,
    `Opened: ${turns[0]?.at ? opened(turns[0].at) : ''}`,
    ...answered.flatMap((t) => ['', answerText(t, origin)]),
    ...(indicators.length ? ['', 'Indicators:', ...indicators.map((i) => `- ${i.type}: ${i.value}`)] : []),
  ].join('\n')
}

export function CopyButton({ text, label, done = 'Copied', kind = 'ghost', size = 'sm' }) {
  const [state, setState] = useState('idle')
  useEffect(() => {
    if (state === 'idle') return undefined
    const timer = setTimeout(() => setState('idle'), 2000)
    return () => clearTimeout(timer)
  }, [state])
  async function copy() {
    try {
      await navigator.clipboard.writeText(typeof text === 'function' ? text() : text)
      setState('copied')
    } catch {
      setState('failed')
    }
  }
  const said = { idle: label, copied: done, failed: 'Couldn’t copy' }[state]
  return (
    <>
      <Button kind={kind} size={size} renderIcon={state === 'copied' ? Checkmark : Copy} onClick={copy}>
        {said}
      </Button>
      <span className="cds--visually-hidden" aria-live="polite">
        {state === 'idle' ? '' : said}
      </span>
    </>
  )
}

// Above the conversation, and kept in view: what this investigation is, and what to do with
// it. Its name is the question that opened it.
export function InvestigationBar({ turns, onReset, ref }) {
  const first = turns[0]
  const specialists = specialistsOf(turns)
  return (
    <div className="ask-case" ref={ref}>
      <div className="ask__col ask-case__inner">
        <h1 className="ask-case__title" title={titleOf(first.question)}>
          {titleOf(first.question)}
        </h1>
        <div className="ask-case__row">
          <p className="ask-case__meta">
            <span>Opened {openedShort(first.at)}</span>
            <span>{plural(turns.length, 'question', 'questions')}</span>
            {specialists.length > 0 && <span>From {specialists.join(', ')} playbooks</span>}
          </p>
          <div className="ask-case__actions">
            <CopyButton text={() => caseNote(turns)} label="Copy case note" />
            <IconButton kind="ghost" size="sm" label="New investigation" align="bottom-end" onClick={onReset}>
              <Renew />
            </IconButton>
          </div>
        </div>
      </div>
    </div>
  )
}

// A path or URL may wrap after each separator, not at any letter.
const breakable = (value) =>
  value.split(/(?<=[\\/.?&=])/).flatMap((part, i) => (i ? [<wbr key={i} />, part] : [part]))

// In the rail beside the conversation: the indicators it names, as IBM Security's data
// decorators show them, its type then its value. A CVE or a technique opens where an analyst
// would look it up; a file, an address, a hash or a URL stays text, so nothing an attacker
// named is one click from being opened.
export function Indicators({ items }) {
  const headId = useId()
  return (
    <section className="ask-iocs" aria-labelledby={headId}>
      <div className="ask-iocs__head">
        <h3 className="ask-iocs__title" id={headId}>
          Indicators
          {items.length > 0 && <span className="ask-iocs__count">{items.length}</span>}
        </h3>
        {items.length > 0 && (
          <CopyButton text={() => items.map((i) => `${i.type}\t${i.value}`).join('\n')} label="Copy" />
        )}
      </div>
      {items.length ? (
        <ul className="ask-iocs__list">
          {items.map((item) => (
            <li key={`${item.type}:${item.value}`} className="ask-ioc">
              <span className="ask-ioc__type">{item.type}</span>
              {item.href ? (
                <a className="ask-ioc__value" href={item.href} target="_blank" rel="noreferrer">
                  {item.value}
                  <Launch size={12} aria-label="opens in a new tab" />
                </a>
              ) : (
                <code className="ask-ioc__value">{breakable(item.value)}</code>
              )}
            </li>
          ))}
        </ul>
      ) : (
        <p className="ask-iocs__empty">
          The CVEs, ATT&CK techniques, files, addresses, hashes and URLs the answers name collect
          here.
        </p>
      )}
    </section>
  )
}
