import { InlineLoading, Toggletip, ToggletipButton, ToggletipContent } from '@carbon/react'
import { CheckmarkFilled, Information, WarningAltFilled } from '@carbon/icons-react'
import { plural } from '../lib/format'

// Each sentence of an answer checked against the passages, by the Hallucination Detection
// adapter: supported, partly supported, not supported, or making no claim to check. It runs
// once the answer is shown, so the line under the answer fills in while the analyst reads,
// and a sentence the passages don't fully support is underlined in the answer itself.

const CLAIMS = new Set(['faithful', 'partial', 'unfaithful'])
const FLAGGED = new Set(['partial', 'unfaithful'])

// What the check found, from the step's output: the sentences with a claim, how many of
// them the passages support, and the ones they don't fully support.
export function sentenceCheck(output) {
  if (!Array.isArray(output)) return null
  const claims = output.filter((s) => CLAIMS.has(s.faithfulness))
  return {
    claims: claims.length,
    supported: claims.filter((s) => s.faithfulness === 'faithful').length,
    flagged: claims.filter((s) => FLAGGED.has(s.faithfulness)),
  }
}

export function checkText(check) {
  const { claims, flagged } = check
  if (!flagged.length) return claims === 1 ? 'Its sentence is supported' : `All ${claims} sentences supported`
  return `${flagged.length} of ${plural(claims, 'sentence', 'sentences')} not fully supported`
}

// Where each flagged sentence sits in the answer, trimmed of the space the adapter's spans
// carry, and found by its text when the offsets don't match it.
export function flaggedSpans(text, flagged) {
  const out = []
  for (const s of flagged ?? []) {
    let begin = s.response_begin
    let end = s.response_end
    if (typeof s.response_text === 'string' && text.slice(begin, end) !== s.response_text) {
      begin = text.indexOf(s.response_text.trim())
      end = begin + s.response_text.trim().length
    }
    while (end > begin && /\s/.test(text[end - 1])) end -= 1
    while (begin < end && /\s/.test(text[begin])) begin += 1
    if (begin >= 0 && end > begin) out.push({ begin, end, sentence: s })
  }
  return out.sort((a, b) => a.begin - b.begin)
}

export default function Faithfulness({ step }) {
  if (!step) return null
  if (step.status === 'running') {
    return (
      <InlineLoading
        className="ask-check ask-check--running"
        description="Checking each sentence against the passages, by Hallucination Detection"
      />
    )
  }
  if (step.status === 'failed') {
    return <p className="ask-check ask-check__text">The sentence check didn’t finish this time.</p>
  }
  const check = step.status === 'completed' ? sentenceCheck(step.output) : null
  if (!check?.claims) return null
  const ok = check.flagged.length === 0
  const Icon = ok ? CheckmarkFilled : WarningAltFilled
  return (
    <div className={`ask-check${ok ? '' : ' ask-check--flagged'}`}>
      <p className="ask-check__text">
        <Icon size={16} className="ask-check__icon" aria-hidden="true" />
        <span>
          <strong>{checkText(check)}</strong> by the passages, checked by Hallucination Detection.
          {!ok && (check.flagged.length === 1 ? ' It’s underlined in the answer.' : ' They’re underlined in the answer.')}
        </span>
      </p>
      <Toggletip align="top" className="ask-sure__about">
        <ToggletipButton label={ok ? 'About this check' : 'Why they aren’t supported'}>
          <Information size={16} />
        </ToggletipButton>
        <ToggletipContent>
          {ok ? (
            <p>
              Hallucination Detection is one of the adapters built into Granite Switch. It split
              the answer into sentences and judged each against the passages it was written from.
            </p>
          ) : (
            <ul className="ask-check__why">
              {check.flagged.map((s) => (
                <li key={s.response_begin}>
                  <q>{s.response_text.trim()}</q>
                  <span>{s.explanation}</span>
                </li>
              ))}
            </ul>
          )}
        </ToggletipContent>
      </Toggletip>
    </div>
  )
}
