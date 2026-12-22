import { useState } from 'react'
import { Tag } from '@carbon/react'
import { ChevronDown, ChevronRight, Launch } from '@carbon/icons-react'
import { CopyButton } from './Investigation'
import { ObservableList } from './Response'
import { adapterName, attackUrl, cweUrl, pct, plural } from '../lib/format'
import { shortAction, verdictTone } from '../lib/triage'

// What each triage step and workbench tool found, drawn the way the conversation draws a
// check: a tag for what it decided, the odds behind it, and what it was sent and answered
// one click away. The same pieces serve the alert's reply, the run's side panel and the
// workbench.

// A probability as a thin meter and its value. `tone` colours it by what a high value means:
// stop for a finding to act on, pass for a clean one, neutral otherwise.
export function Odds({ p, label, tone = 'neutral' }) {
  const width = typeof p === 'number' ? Math.max(2, Math.round(p * 100)) : 0
  return (
    <div className={`soc-odds soc-odds--${tone}`}>
      {label && <span className="soc-odds__label">{label}</span>}
      <span className="soc-odds__track" aria-hidden="true">
        <span className="soc-odds__fill" style={{ width: `${width}%` }} />
      </span>
      <span className="soc-odds__value">{pct(p)}</span>
    </div>
  )
}

// Decision's odds over its options, the one it chose first in bold. Each option is a letter
// the adapter answers with; its odds are the letter's share of the top tokens.
export function Distribution({ choices, toneOf }) {
  const best = Math.max(...choices.map((c) => c.probability))
  return (
    <ol className="soc-dist">
      {choices.map((c) => {
        const chosen = c.probability === best
        return (
          <li key={c.label} className={chosen ? 'soc-dist__row soc-dist__row--chosen' : 'soc-dist__row'}>
            <span className="soc-dist__option">{c.option}</span>
            <Odds p={c.probability} tone={toneOf ? toneOf(c, chosen) : chosen ? 'accent' : 'neutral'} />
          </li>
        )
      })}
    </ol>
  )
}

// An ATT&CK technique or a CWE weakness, as the conversation's indicators open one: where an
// analyst would look it up. An id the tables don't know says so.
export function Technique({ t, fallbackName }) {
  if (!t?.id) return null
  return (
    <a className="soc-ref" href={attackUrl(t.id)} target="_blank" rel="noreferrer">
      <code className="soc-ref__id">{t.id}</code>
      <span className="soc-ref__name">{t.name || fallbackName || 'Not in ATT&CK v15.1'}</span>
      <Launch size={12} aria-label="opens in a new tab" />
    </a>
  )
}

export function Weakness({ c }) {
  if (!c?.id) return null
  return (
    <a className="soc-ref" href={cweUrl(c.id)} target="_blank" rel="noreferrer">
      <code className="soc-ref__id">{c.id}</code>
      <span className="soc-ref__name">{c.name || 'Not in the CWE list'}</span>
      <Launch size={12} aria-label="opens in a new tab" />
    </a>
  )
}

// A CVSS v3.1 vector, its score as the spec computes it, and each base metric in words.
export function Cvss({ o, metrics = true }) {
  const sev = o.severity.toLowerCase()
  return (
    <div className="soc-cvss">
      <p className="soc-cvss__head">
        <span className={`soc-cvss__score soc-sev--${sev}`}>{o.score.toFixed(1)}</span>
        <span className="soc-cvss__sev">{o.severity}</span>
        <code className="soc-cvss__vector">{o.vector}</code>
      </p>
      {metrics && (
        <dl className="soc-cvss__metrics">
          {o.metrics.map((m) => (
            <div key={m.metric}>
              <dt>{m.name}</dt>
              <dd>{m.label}</dd>
            </div>
          ))}
        </dl>
      )}
    </div>
  )
}

// What a call was sent and what it answered, folded away until asked for.
export function RequestTrace({ trace, label = 'Request and raw reply' }) {
  const [open, setOpen] = useState(false)
  if (!trace) return null
  const request = JSON.stringify(trace.request, null, 2)
  const Icon = open ? ChevronDown : ChevronRight
  return (
    <div className="soc-trace">
      <button type="button" className="ask-link soc-trace__toggle" aria-expanded={open} onClick={() => setOpen(!open)}>
        <Icon size={16} aria-hidden="true" />
        {label}
        {trace.adapter && trace.adapter !== 'base' ? `, ${adapterName(trace.adapter)}` : ''}
      </button>
      {trace.usage?.prompt_tokens ? (
        <span className="soc-trace__meta">
          {trace.usage.prompt_tokens} tokens in, {trace.usage.completion_tokens ?? '?'} out
        </span>
      ) : null}
      {open && (
        <div className="soc-trace__body">
          <div className="soc-trace__head">
            <span>POST /v1/chat/completions</span>
            <CopyButton text={request} label="Copy request" />
          </div>
          <pre className="soc-code">{request}</pre>
          <div className="soc-trace__head">
            <span>Reply</span>
          </div>
          <pre className="soc-code">{trace.raw || '(empty)'}</pre>
        </div>
      )}
    </div>
  )
}

const POLICY = {
  Yes: ['green', 'Complies with the policy'],
  No: ['red', 'Breaks the policy'],
  Ambiguous: ['warm-gray', 'The policy can’t tell'],
}

const VERDICT_TAG = { malicious: 'red', suspicious: 'magenta', benign: 'green' }

function Verdict({ yes, text, p, label }) {
  return (
    <>
      <div className="try-call__verdict">
        <Tag type={yes ? 'red' : 'green'} size="md">
          {text}
        </Tag>
      </div>
      <Odds p={p} label={label} tone={yes ? 'stop' : 'neutral'} />
    </>
  )
}

// One step's or tool's full finding, as the side panel lists it under the step.
export function StepFinding({ id, o, kind, onDeep }) {
  if (!o) return null
  switch (id) {
    case 'injection':
      return (
        <Verdict
          yes={o.injected}
          text={o.injected ? 'Instructions planted in the data' : 'No instructions in the data'}
          p={o.probability}
          label="Injection"
        />
      )
    case 'observables':
      return <ObservableList result={o} />
    case 'technique':
      return (
        <>
          <Technique t={o.technique} fallbackName={o.technique_name} />
          {o.reasoning && <p className="try-call__quote">{o.reasoning}</p>}
          {onDeep && (
            <button type="button" className="ask-link" onClick={onDeep}>
              Reason it through with MITRE ATT&CK Classification
              <ChevronRight size={16} aria-hidden="true" />
            </button>
          )}
        </>
      )
    case 'guardian':
      return <Verdict yes={o.meets} text={o.meets ? 'Meets the criterion' : 'Doesn’t meet it'} p={o.probability} label="Meets it" />
    case 'phishing':
      return <Verdict yes={o.meets} text={o.meets ? 'Phishing' : 'Not phishing'} p={o.probability} label="Phishing" />
    case 'social':
      return (
        <Verdict
          yes={o.malicious}
          text={o.malicious ? 'Eliciting for illegitimate reasons' : 'An ordinary conversation'}
          p={o.probability}
          label="Malicious"
        />
      )
    case 'cvss':
      return <Cvss o={o} />
    case 'cwe':
      return <Weakness c={o.cwe} />
    case 'techniques':
      return o.techniques.length ? (
        <ul className="soc-refs">
          {o.techniques.map((t) => (
            <li key={t.id}>
              <Technique t={t} />
            </li>
          ))}
        </ul>
      ) : (
        <p className="try-call__note">No techniques named.</p>
      )
    case 'sentences': {
      const flagged = o.sentences.filter((s) => s.p_mention >= 0.5).length
      return (
        <p className="try-call__note">
          Sentence Gate read {plural(o.sentences.length, 'sentence', 'sentences')} in {plural(o.gate_calls, 'call', 'calls')} at
          once, and Sentence Link named what the {flagged} it flagged mention. They’re marked in the report.
        </p>
      )
    }
    case 'verdict':
    case 'action':
      return (
        <>
          <p className="try-call__note">{o.question}</p>
          <Distribution
            choices={o.choices}
            toneOf={
              id === 'verdict'
                ? (c, chosen) => (chosen ? verdictTone(kind, o.key) : 'neutral')
                : undefined
            }
          />
        </>
      )
    case 'policy': {
      const [tag, text] = POLICY[o.complies] ?? POLICY.Ambiguous
      return (
        <>
          <div className="try-call__verdict">
            <Tag type={tag} size="md">
              {text}
            </Tag>
          </div>
          <div className="soc-odds-set">
            {['Yes', 'No', 'Ambiguous'].map((k) => (
              <Odds key={k} p={o.probabilities[k]} label={k} tone={k === o.complies ? (k === 'Yes' ? 'pass' : 'stop') : 'neutral'} />
            ))}
          </div>
          <p className="try-call__note">What it judged: {o.scenario}</p>
        </>
      )
    }
    case 'note':
      return <p className="try-call__quote">{o.note}</p>
    case 'note_check':
      return (
        <>
          <div className="try-call__verdict">
            <Tag type={o.satisfied ? 'green' : 'warm-gray'} size="md">
              {o.satisfied ? 'Meets the rules' : 'Misses the rules'}
            </Tag>
          </div>
          <Odds p={o.probability} label="Meets them" tone={o.satisfied ? 'pass' : 'stop'} />
          <p className="try-call__note">The rules: {o.requirement}</p>
        </>
      )
    case 'note_facts':
      return (
        <>
          <div className="try-call__verdict">
            <Tag type={o.incorrect ? 'warm-gray' : 'green'} size="md">
              {o.incorrect ? 'A claim the alert doesn’t back' : 'Every claim backed'}
            </Tag>
          </div>
          <Odds p={o.probability} label="Unsupported" tone={o.incorrect ? 'stop' : 'neutral'} />
          {o.correction && (
            <>
              <p className="try-call__note">Factuality Correction rewrote it:</p>
              <p className="try-call__quote">{o.correction}</p>
            </>
          )}
        </>
      )
    default:
      return <pre className="soc-code">{JSON.stringify(o, null, 2)}</pre>
  }
}

// The step's findings in a row each, for the reply under the alert: what an analyst scans
// before reading on. The verdict, action, policy and note have places of their own.
export function findingRows(steps, kind) {
  const rows = []
  for (const s of steps) {
    const o = s.state?.status === 'completed' ? s.state.output : null
    if (!o) continue
    if (s.id === 'injection') {
      rows.push({ id: s.id, label: 'Prompt injection', tone: o.injected ? 'stop' : 'pass', value: o.injected ? `Found, ${pct(o.probability)}` : `None, ${pct(o.probability)}` })
    } else if (s.id === 'technique') {
      rows.push({ id: s.id, label: 'ATT&CK technique', value: <Technique t={o.technique} fallbackName={o.technique_name} /> })
    } else if (s.id === 'phishing') {
      rows.push({ id: s.id, label: 'Phishing', tone: o.meets ? 'stop' : 'pass', value: `${o.meets ? 'Yes' : 'No'}, ${pct(o.probability)}` })
    } else if (s.id === 'social') {
      rows.push({ id: s.id, label: 'Social engineering', tone: o.malicious ? 'stop' : 'pass', value: `${o.malicious ? 'Yes' : 'No'}, ${pct(o.probability)}` })
    } else if (s.id === 'cvss') {
      rows.push({ id: s.id, label: 'CVSS v3.1', value: <Cvss o={o} metrics={false} /> })
    } else if (s.id === 'cwe') {
      rows.push({ id: s.id, label: 'Weakness', value: <Weakness c={o.cwe} /> })
    } else if (s.id === 'techniques') {
      rows.push({
        id: s.id,
        label: 'Techniques',
        value: o.techniques.length ? (
          <ul className="soc-refs">
            {o.techniques.map((t) => (
              <li key={t.id}>
                <Technique t={t} />
              </li>
            ))}
          </ul>
        ) : (
          'None named'
        ),
      })
    } else if (s.id === 'sentences') {
      const flagged = o.sentences.filter((x) => x.p_mention >= 0.5).length
      rows.push({ id: s.id, label: 'Sentences', value: `${flagged} of ${o.sentences.length} name a technique or tactic, marked in the report` })
    } else if (s.id === 'action') {
      rows.push({ id: s.id, label: 'Next action', value: <strong>{shortAction(o.choice.option)}</strong>, note: pct(o.choice.probability) })
    }
  }
  return rows
}

export { VERDICT_TAG }
