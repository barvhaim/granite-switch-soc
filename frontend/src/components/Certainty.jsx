import { Toggletip, ToggletipButton, ToggletipContent } from '@carbon/react'
import { Information, WarningAltFilled } from '@carbon/icons-react'

// How certain the model is of an answer, as the Uncertainty adapter rates it. The adapter
// answers with a digit, 0 to 9, for 5% to 95%, and Mellea weighs the ten by their odds, so
// the score falls anywhere between. The meter's ten cells are its tenths, lit up to the one
// the score falls in. Under even odds the line says what to do about it, with an icon, so
// the meter's colour never carries that alone.

export const LOW = 0.5

export const certaintyCells = (value) => Math.min(10, Math.max(1, Math.floor(value * 10 + 1e-9) + 1))

export const certaintyText = (value) => `${Math.round(value * 100)}% certain`

export default function Certainty({ value }) {
  if (typeof value !== 'number') return null
  const pct = Math.round(value * 100)
  const lit = certaintyCells(value)
  const low = value < LOW
  return (
    <div className={`ask-sure${low ? ' ask-sure--low' : ''}`}>
      <span className="ask-sure__meter" aria-hidden="true">
        {Array.from({ length: 10 }, (_, i) => (
          <span key={i} className={i < lit ? 'ask-sure__cell ask-sure__cell--on' : 'ask-sure__cell'} />
        ))}
      </span>
      <p className="ask-sure__text">
        {low && <WarningAltFilled size={16} className="ask-sure__warn" aria-hidden="true" />}
        <span>
          <strong>{certaintyText(value)}</strong>, by the Uncertainty adapter.
          {low && ' Read the passages before you act on it.'}
        </span>
      </p>
      <Toggletip align="top" className="ask-sure__about">
        <ToggletipButton label="About this certainty">
          <Information size={16} />
        </ToggletipButton>
        <ToggletipContent>
          <p>
            Uncertainty is one of the adapters built into Granite Switch. It reads the question,
            the passages and this answer. Its model card says an answer it marks {pct}% certain is
            right about {pct}% of the time.
          </p>
        </ToggletipContent>
      </Toggletip>
    </div>
  )
}
