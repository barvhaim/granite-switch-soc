import { useEffect, useState } from 'react'
import { InlineLoading } from '@carbon/react'
import { Timer } from '@carbon/icons-react'
import { ms } from '../lib/format'

// Pieces of the hub's Try it (TryShared.jsx) this app's conversation uses.

// How long the checks took, shown where the answer is. The claim is that switching a
// capability on costs one quick call to the same model, and this number is the evidence.
export function Speed({ value, caption, size = 'sm' }) {
  if (value == null) return null
  return (
    <span className={`try-speed try-speed--${size}`}>
      <span className="try-speed__reading">
        <Timer size={size === 'lg' ? 20 : 16} className="try-speed__icon" aria-hidden="true" />
        <span className="try-speed__value">
          <span className="cds--visually-hidden">Took </span>
          {ms(value)}
        </span>
      </span>
      {caption && <span className="try-speed__caption">{caption}</span>}
    </span>
  )
}

// The examples an empty conversation starts from. Each is a card that sends its question
// when picked, so it has to look like something to press.
// What a step picked in the map shows, brought into view in its panel.
export function bringIntoView(root, selector) {
  const el = root?.querySelector(selector)
  const still = window.matchMedia?.('(prefers-reduced-motion: reduce)').matches
  el?.scrollIntoView({ block: 'nearest', behavior: still ? 'auto' : 'smooth' })
}

// Said before a question, so the wait Starting shows isn't the first the visitor hears of it.
export const WAKES =
  'The model shuts down after an hour without use, so the first answer after that can ' +
  'take a few minutes while it starts again.'

const clock = (value) => {
  const s = Math.floor(value / 1000)
  return `${Math.floor(s / 60)}:${String(s % 60).padStart(2, '0')}`
}

// While the endpoint starts (api/client.js sends the question again until it answers). The
// clock is hidden from screen readers: it sits in a live region, which would read it out
// every second.
export function Starting({ wait }) {
  const [now, setNow] = useState(() => Date.now())
  useEffect(() => {
    const timer = setInterval(() => setNow(Date.now()), 1000)
    return () => clearInterval(timer)
  }, [])
  return (
    <div className="try-starting">
      <InlineLoading description="The model’s endpoint is starting up…" />
      <p className="try-starting__note">
        This page tries again every {Math.round(wait.every / 1000)} seconds, for up to{' '}
        {Math.round((wait.until - wait.since) / 60_000)} minutes.{' '}
        <span aria-hidden="true">Waiting {clock(Math.max(0, now - wait.since))}</span>
      </p>
    </div>
  )
}
