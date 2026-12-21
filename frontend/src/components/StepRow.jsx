import { WarningAltFilled, CheckmarkFilled, CloseFilled, CircleDash, SubtractAlt } from '@carbon/icons-react'
import { Distribution, Prob, Spinner, Technique, Token, Trace, Weakness } from './bits.jsx'
import { ms } from '../lib/format.js'

const POLICY = {
  Yes: { text: 'Complies with the policy', tone: 'ok' },
  No: { text: 'Breaks the policy', tone: 'danger' },
  Ambiguous: { text: 'The policy needs more information to decide', tone: 'warn' },
}

const VERDICT_TONE = { malicious: 'danger', suspicious: 'warn', benign: 'ok' }

function StatusIcon({ status, tone }) {
  if (status === 'running') return <span className="step__pulse" aria-label="Running" />
  if (status === 'completed') {
    if (tone === 'danger') return <WarningAltFilled size={16} className="tone-danger" aria-label="Flagged" />
    return <CheckmarkFilled size={16} className="tone-quiet" aria-label="Done" />
  }
  if (status === 'failed') return <CloseFilled size={16} className="tone-danger" aria-label="Failed" />
  if (status === 'skipped') return <SubtractAlt size={16} className="tone-faint" aria-label="Skipped" />
  return <CircleDash size={16} className="tone-faint" aria-label="Waiting" />
}

// What a finished step found, in one line where it fits, and the tone of that finding.
function body(step, onDeep) {
  const o = step.output
  switch (step.step) {
    case 'injection':
      return {
        tone: o.injected ? 'danger' : 'ok',
        node: (
          <>
            <p className="step__headline">
              {o.injected
                ? 'The alert data tries to instruct the assistant. Its text is treated as the attacker’s.'
                : 'No instructions to the assistant in the alert data.'}
            </p>
            <Prob p={o.probability} label="Injection" tone={o.injected ? 'danger' : 'neutral'} />
          </>
        ),
      }
    case 'technique':
      return {
        node: (
          <>
            <Technique t={o.technique} fallbackName={o.technique_name} />
            {o.reasoning && <p className="step__detail">{o.reasoning}</p>}
            {onDeep && (
              <button type="button" className="link-btn" onClick={onDeep}>
                Explain it step by step with mitre_attack_classification
              </button>
            )}
          </>
        ),
      }
    case 'phishing':
      return {
        tone: o.meets ? 'danger' : 'ok',
        node: (
          <>
            <p className="step__headline">{o.meets ? 'Guardian judges it phishing.' : 'Guardian doesn’t judge it phishing.'}</p>
            <Prob p={o.probability} label="Phishing" tone={o.meets ? 'danger' : 'neutral'} />
          </>
        ),
      }
    case 'social':
      return {
        tone: o.malicious ? 'danger' : 'ok',
        node: (
          <>
            <p className="step__headline">
              {o.malicious ? 'The contact is eliciting information for illegitimate reasons.' : 'An ordinary conversation.'}
            </p>
            <Prob p={o.probability} label="Malicious" tone={o.malicious ? 'danger' : 'neutral'} />
          </>
        ),
      }
    case 'cvss':
      return {
        tone: o.score >= 9 ? 'danger' : undefined,
        node: (
          <>
            <p className="cvss">
              <span className={`cvss__score sev-${o.severity.toLowerCase()}`}>{o.score.toFixed(1)}</span>
              <span className="cvss__sev">{o.severity}</span>
              <code className="cvss__vector">{o.vector}</code>
            </p>
            <dl className="metrics">
              {o.metrics.map((m) => (
                <div key={m.metric}>
                  <dt>{m.name}</dt>
                  <dd>{m.label}</dd>
                </div>
              ))}
            </dl>
          </>
        ),
      }
    case 'cwe':
      return { node: <Weakness c={o.cwe} /> }
    case 'techniques':
      return {
        node: o.techniques.length ? (
          <div className="chips">
            {o.techniques.map((t) => (
              <Technique key={t.id} t={t} />
            ))}
          </div>
        ) : (
          <p className="step__detail">No techniques named.</p>
        ),
      }
    case 'sentences': {
      const flagged = o.sentences.filter((s) => s.p_mention >= 0.5)
      return {
        node: (
          <>
            <p className="step__headline">
              {flagged.length} of {o.sentences.length} sentences mention a technique or tactic.
            </p>
            <p className="step__detail">
              sent_gate read every sentence ({o.gate_calls} calls at once), and sent_link named what the {o.link_calls}{' '}
              flagged ones mention. They’re highlighted in the report.
            </p>
          </>
        ),
      }
    }
    case 'verdict':
    case 'action':
      return {
        tone: step.step === 'verdict' ? VERDICT_TONE[o.key] : undefined,
        node: (
          <>
            <p className="step__question">{o.question}</p>
            <Distribution
              choices={o.choices}
              toneOf={
                step.step === 'verdict'
                  ? (c) => (c.label === o.choice.label ? VERDICT_TONE[o.key] || 'accent' : 'neutral')
                  : undefined
              }
            />
          </>
        ),
      }
    case 'policy': {
      const p = POLICY[o.complies]
      return {
        tone: p.tone === 'ok' ? 'ok' : 'danger',
        node: (
          <>
            <p className={`step__headline tone-${p.tone}`}>{p.text}</p>
            <div className="probs">
              {['Yes', 'No', 'Ambiguous'].map((k) => (
                <Prob key={k} p={o.probabilities[k]} label={k} tone={k === o.complies ? p.tone : 'neutral'} />
              ))}
            </div>
            <details className="fold">
              <summary>The scenario it judged</summary>
              <p>{o.scenario}</p>
            </details>
          </>
        ),
      }
    }
    case 'note':
      return { node: <p className="note">{o.note}</p> }
    case 'note_check':
      return {
        tone: o.satisfied ? 'ok' : 'danger',
        node: (
          <>
            <p className="step__headline">{o.satisfied ? 'The note meets the requirement.' : 'The note misses the requirement.'}</p>
            <Prob p={o.probability} label="Meets it" tone={o.satisfied ? 'ok' : 'danger'} />
            <p className="step__detail">{o.requirement}</p>
          </>
        ),
      }
    case 'note_facts':
      return {
        tone: o.incorrect ? 'danger' : 'ok',
        node: (
          <>
            <p className="step__headline">
              {o.incorrect
                ? 'The note claims something the alert doesn’t support.'
                : 'Every claim in the note is backed by the alert and the findings.'}
            </p>
            <Prob p={o.probability} label="Unsupported" tone={o.incorrect ? 'danger' : 'neutral'} />
            {o.correction && (
              <>
                <p className="step__detail">Factuality Correction rewrote it:</p>
                <p className="note">{o.correction}</p>
              </>
            )}
          </>
        ),
      }
    default:
      return { node: <pre className="code">{JSON.stringify(o, null, 2)}</pre> }
  }
}

const SKIPPED = {
  switched_off: 'Switched off for this run.',
  not_served: 'This checkpoint doesn’t have this adapter.',
}

export default function StepRow({ step, title, live, onDeep }) {
  const adapters = step.adapters || []
  let content = null
  let tone
  if (step.status === 'completed' && step.output) {
    const b = body(step, onDeep)
    content = b.node
    tone = b.tone
  } else if (step.status === 'running') {
    content = <Spinner label={adapters.length ? 'The model is answering through this adapter' : 'The base model is writing'} />
  } else if (step.status === 'failed') {
    content = <p className="step__detail tone-danger">{step.message}</p>
  } else if (step.status === 'skipped') {
    content = <p className="step__detail">{SKIPPED[step.reason] || 'Not reached.'}</p>
  }
  const trace = step.output?.trace || step.trace
  return (
    <li className={`step step--${step.status} ${tone ? `step--${tone}` : ''}`}>
      <div className="step__rail">
        <StatusIcon status={step.status} tone={tone} />
      </div>
      <div className="step__main">
        <div className="step__head">
          <h3 className="step__title">{title}</h3>
          <span className="step__tokens">
            {adapters.length ? adapters.map((a) => <Token key={a} name={a} live={live} />) : <Token live={live} />}
          </span>
          {step.duration_ms != null && <span className="step__time">{ms(step.duration_ms)}</span>}
        </div>
        {content}
        {trace && <Trace trace={trace} extra={step.output?.correction_trace ? <Trace trace={step.output.correction_trace} /> : null} />}
      </div>
    </li>
  )
}

