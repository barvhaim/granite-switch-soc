import { Fragment, useEffect, useState } from 'react'
import { Button } from '@carbon/react'
import { Checkmark, Copy } from '@carbon/icons-react'
import { decorate } from './Decorator'
import { sectionName } from '../lib/format'
import { checkText, flaggedSpans, sentenceCheck } from './Faithfulness'
export { queriesIn } from '../lib/playbook'

// What an answer is made of besides its words: which sentence each passage backs, the
// passages themselves, and the queries and rules they hold, as an analyst carries them into
// a case.

// The answer's cited sentences, in order, each with the passages that back it. Spans come as
// offsets into the answer; if the text there doesn't match, the quoted sentence is found
// instead, and overlaps keep the first.
export function citedSpans(text, citations, documents) {
  const bySpan = new Map()
  for (const c of citations ?? []) {
    let begin = c.response_begin
    let end = c.response_end
    if (typeof c.response_text === 'string' && text.slice(begin, end) !== c.response_text) {
      begin = text.indexOf(c.response_text.trim())
      end = begin + c.response_text.trim().length
    }
    // The adapter's sentence spans carry the space after them; the number belongs on the
    // sentence, not on the start of the next one.
    while (end > begin && /\s/.test(text[end - 1])) end -= 1
    while (begin < end && /\s/.test(text[begin])) begin += 1
    if (begin < 0 || end <= begin) continue
    const key = `${begin}:${end}`
    const span = bySpan.get(key) ?? { begin, end, ids: new Set() }
    span.ids.add(String(c.citation_doc_id))
    bySpan.set(key, span)
  }
  const spans = []
  let at = 0
  for (const span of [...bySpan.values()].sort((a, b) => a.begin - b.begin)) {
    if (span.begin < at) continue
    const docs = [...span.ids]
      .map((id) => documents.find((d) => String(d.id) === id))
      .filter(Boolean)
      .sort((a, b) => a.n - b.n)
    spans.push({ begin: span.begin, end: span.end, docs })
    at = span.end
  }
  return spans
}

// The answer with each cited sentence marked and numbered by its passage. A number opens
// its passage.
export function CitedAnswer({ ref, text, citations, documents, flagged, onShowDoc }) {
  const spans = citedSpans(text, citations, documents)
  const flags = flaggedSpans(text, flagged)
  // Cut the text wherever a cited span or a flagged sentence starts or ends; each piece is
  // marked as cited, underlined as not fully supported, both or neither.
  const cuts = [...new Set([0, text.length, ...[...spans, ...flags].flatMap((s) => [s.begin, s.end])])]
    .filter((n) => n >= 0 && n <= text.length)
    .sort((a, b) => a - b)
  const parts = []
  for (let i = 0; i < cuts.length - 1; i += 1) {
    const [a, b] = [cuts[i], cuts[i + 1]]
    const span = spans.find((s) => s.begin <= a && b <= s.end)
    const flag = flags.find((f) => f.begin <= a && b <= f.end)
    let piece = decorate(text.slice(a, b), `t${a}`)
    if (flag) {
      piece = (
        <span className="ask-unsure">
          {piece}
          {b === flag.end && <span className="cds--visually-hidden ask-unsure__note"> (not fully supported by the passages)</span>}
        </span>
      )
    }
    if (span) piece = <mark className="rag-cite">{piece}</mark>
    parts.push(
      <Fragment key={a}>
        {piece}
        {span &&
          b === span.end &&
          span.docs.map((d) => (
            // A word joiner first: a button breaks the line on either side like a character
            // of its own, which left a number alone at the start of the next line.
            <sup key={d.id} className="rag-cite__n">
              {'⁠'}
              <button
                type="button"
                className="ask-cite"
                aria-label={`Passage ${d.n}: ${d.title}, ${sectionName(d)}`}
                onClick={() => onShowDoc?.(d.id)}
              >
                {d.n}
              </button>
            </sup>
          ))}
      </Fragment>,
    )
  }
  return (
    <p className="try-msg__text ask-answer" ref={ref}>
      {parts}
    </p>
  )
}

// The answer as text for a case note or ticket: the question, the answer with its citation
// numbers, how certain the model is of it, and each cited passage with a link to its
// playbook here.
export function answerText({ question, result, steps }, origin = window.location.origin) {
  const reply = result.reply ?? ''
  const docs = result.documents ?? []
  const spans = citedSpans(reply, result.citations, docs)
  let text = ''
  let at = 0
  for (const span of spans) {
    text += reply.slice(at, span.end) + span.docs.map((d) => `[${d.n}]`).join('')
    at = span.end
  }
  text += reply.slice(at)
  const cited = docs.filter((d) => spans.some((s) => s.docs.includes(d)))
  const sources = cited.map(
    (d) => `[${d.n}] ${d.title}, ${sectionName(d)}. ${origin}/playbooks/${d.playbook}`,
  )
  const sure =
    typeof result.certainty === 'number'
      ? ['', `Certainty: ${Math.round(result.certainty * 100)}%, rated by the Uncertainty adapter.`]
      : []
  const check = sentenceCheck(steps?.faithfulness?.output)
  const checked = check?.claims
    ? [
        ...(sure.length ? [] : ['']),
        `Checked: ${checkText(check)} by the passages, by Hallucination Detection.`,
        ...check.flagged.map((s) => `- Not fully supported: "${s.response_text.trim()}"`),
      ]
    : []
  return [
    `Question: ${question}`,
    '',
    text.trim(),
    ...sure,
    ...checked,
    ...(sources.length ? ['', 'Sources:', ...sources] : []),
  ].join('\n')
}

export function CopyAnswer({ turn }) {
  const [state, setState] = useState('idle')
  useEffect(() => {
    if (state === 'idle') return undefined
    const timer = setTimeout(() => setState('idle'), 2000)
    return () => clearTimeout(timer)
  }, [state])
  async function copy() {
    try {
      await navigator.clipboard.writeText(answerText(turn))
      setState('copied')
    } catch {
      setState('failed')
    }
  }
  const label = { idle: 'Copy with sources', copied: 'Copied', failed: 'Couldn’t copy. Select the text instead.' }[state]
  return (
    <>
      <Button kind="ghost" size="sm" renderIcon={state === 'copied' ? Checkmark : Copy} onClick={copy}>
        {label}
      </Button>
      <span className="cds--visually-hidden" aria-live="polite">
        {state === 'idle' ? '' : label}
      </span>
    </>
  )
}

// A passage reaches the model headed with its playbook and section, so a citation of its
// first sentence carries that heading; the page names both already, so it's cut here, with
// the list marker the sentence began with.
function plainQuote(doc, text) {
  const head = `${doc.title}: ${doc.section}`
  const body = text.startsWith(head) ? text.slice(head.length) : text
  return body.replace(/^\s*(?:[-*]|\d+\.)\s+/, '').trim()
}

export function quotesFor(doc, citations) {
  return [
    ...new Set(
      (citations ?? [])
        .filter((c) => String(c.citation_doc_id) === String(doc.id))
        .map((c) => c.citation_text && plainQuote(doc, c.citation_text.trim()))
        .filter(Boolean),
    ),
  ]
}

// The passages an answer cites, one card per playbook: its name, then each cited section,
// numbered as the answer cites it, which opens the passage. A passage it read but didn't cite
// is left to How it ran, so the cards are the evidence for what the answer says. With nothing
// cited, or nothing answered, every passage it read is shown, so the analyst can judge for
// themselves. Only a low rating is flagged, since that's the one that changes what an analyst
// does with it.
export function Sources({ documents, citations, title = 'Sources', onShowDoc }) {
  const cited = new Set((citations ?? []).map((c) => String(c.citation_doc_id)))
  const shown = cited.size ? (documents ?? []).filter((d) => cited.has(String(d.id))) : (documents ?? [])
  if (!shown.length) return null
  const groups = new Map()
  for (const doc of shown) {
    const group = groups.get(doc.playbook) ?? { ...doc, docs: [] }
    group.docs.push(doc)
    groups.set(doc.playbook, group)
  }
  return (
    <section className="ask-sources" aria-label={title}>
      <h3 className="ask-sources__title">{title}</h3>
      <ul className="ask-sources__list">
        {[...groups.values()].map((group) => (
          <li key={group.playbook} className="ask-source">
            <span className="ask-source__title">{group.title}</span>
            {group.confidence === 'low' && <span className="ask-source__low">Low confidence</span>}
            <span className="ask-source__passages">
              {group.docs.map((doc) => (
                <button
                  key={doc.id}
                  type="button"
                  className="ask-source__passage"
                  aria-label={`${doc.title}, ${sectionName(doc)}, passage ${doc.n}`}
                  onClick={() => onShowDoc(doc.id)}
                >
                  <span className="ask-source__n" aria-hidden="true">
                    {doc.n}
                  </span>
                  <span aria-hidden="true">{sectionName(doc)}</span>
                </button>
              ))}
            </span>
          </li>
        ))}
      </ul>
    </section>
  )
}
