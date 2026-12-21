import { useState } from 'react'
import { ChevronDown, ChevronRight, Copy, Checkmark, Launch } from '@carbon/icons-react'
import { attackUrl, cweUrl, pct, token } from '../lib/format.js'

// One probability as a bar. `tone` colors it by what a high value means here.
export function Prob({ p, label, tone = 'neutral' }) {
  const width = typeof p === 'number' ? Math.max(2, Math.round(p * 100)) : 0
  return (
    <div className={`prob prob--${tone}`}>
      {label && <span className="prob__label">{label}</span>}
      <span className="prob__track" aria-hidden="true">
        <span className="prob__fill" style={{ width: `${width}%` }} />
      </span>
      <span className="prob__value">{pct(p)}</span>
    </div>
  )
}

// Decision's distribution over its options, the chosen one marked.
export function Distribution({ choices, toneOf }) {
  const best = Math.max(...choices.map((c) => c.probability))
  return (
    <ol className="dist">
      {choices.map((c) => (
        <li key={c.label} className={c.probability === best ? 'dist__row is-chosen' : 'dist__row'}>
          <span className="dist__letter">{c.label}</span>
          <span className="dist__option">{c.option}</span>
          <Prob p={c.probability} tone={toneOf ? toneOf(c) : c.probability === best ? 'accent' : 'neutral'} />
        </li>
      ))}
    </ol>
  )
}

export function Technique({ t, fallbackName }) {
  if (!t?.id) return null
  return (
    <a className={t.known ? 'technique' : 'technique is-unknown'} href={attackUrl(t.id)} target="_blank" rel="noreferrer">
      <span className="technique__id">{t.id}</span>
      <span className="technique__name">{t.name || fallbackName || 'Not in ATT&CK v15.1'}</span>
    </a>
  )
}

export function Weakness({ c }) {
  if (!c?.id) return null
  return (
    <a className={c.known ? 'technique' : 'technique is-unknown'} href={cweUrl(c.id)} target="_blank" rel="noreferrer">
      <span className="technique__id">{c.id}</span>
      <span className="technique__name">{c.name || 'Not in the CWE list'}</span>
    </a>
  )
}

export function Token({ name, live }) {
  return <code className={live ? 'ctl is-live' : 'ctl'}>{name ? token(name) : 'base model'}</code>
}

export function CopyButton({ text, label = 'Copy' }) {
  const [done, setDone] = useState(false)
  return (
    <button
      type="button"
      className="ghost-btn"
      onClick={() => {
        navigator.clipboard?.writeText(text).then(() => {
          setDone(true)
          setTimeout(() => setDone(false), 1500)
        })
      }}
    >
      {done ? <Checkmark size={14} /> : <Copy size={14} />}
      {done ? 'Copied' : label}
    </button>
  )
}

// What an adapter was sent and what it answered, folded away until asked for.
export function Trace({ trace, extra }) {
  const [open, setOpen] = useState(false)
  if (!trace) return null
  const request = JSON.stringify(trace.request, null, 2)
  return (
    <div className="trace">
      <button type="button" className="trace__toggle" aria-expanded={open} onClick={() => setOpen(!open)}>
        {open ? <ChevronDown size={14} /> : <ChevronRight size={14} />}
        Request and raw reply
        {trace.usage?.prompt_tokens ? (
          <span className="trace__meta">
            {trace.usage.prompt_tokens} in, {trace.usage.completion_tokens ?? '?'} out
          </span>
        ) : null}
      </button>
      {open && (
        <div className="trace__body">
          <div className="trace__head">
            <span>POST /v1/chat/completions</span>
            <CopyButton text={request} label="Copy request" />
          </div>
          <pre className="code">{request}</pre>
          <div className="trace__head">
            <span>Reply</span>
          </div>
          <pre className="code">{trace.raw || '(empty)'}</pre>
          {extra}
        </div>
      )}
    </div>
  )
}

export function ExternalLink({ href, children }) {
  return (
    <a href={href} target="_blank" rel="noreferrer" className="ext">
      {children}
      <Launch size={12} />
    </a>
  )
}

export function Spinner({ label = 'Working' }) {
  return (
    <span className="spinner" role="status">
      <span className="spinner__dot" aria-hidden="true" />
      {label}
    </span>
  )
}
