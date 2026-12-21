import { token } from '../lib/format.js'

// Every adapter in the checkpoint, by its control token: the ones this alert's triage uses
// stand out, the one the model is answering through right now lights up, and the ones it
// already went through stay marked. One model, a switch per step.
export default function Switchboard({ catalog, used = new Set(), done = new Set(), live = new Set(), compact }) {
  const items = catalog?.items || []
  if (!items.length) return null
  const groups = catalog.groups || {}
  const byGroup = {}
  for (const a of items) (byGroup[a.group] ||= []).push(a)
  const order = [...Object.keys(groups), 'other'].filter((g) => byGroup[g])
  const count = items.filter((a) => a.served !== false).length
  return (
    <section className={compact ? 'board board--compact' : 'board'} aria-label="Adapters in the checkpoint">
      <header className="board__head">
        <h2>Switchboard</h2>
        <p>
          {count} adapters on one model. {used.size ? `This triage switches through ${used.size}.` : ''}
        </p>
      </header>
      {order.map((g) => (
        <div key={g} className="board__group">
          <h3>{groups[g] || 'Other'}</h3>
          <ul>
            {byGroup[g].map((a) => {
              const state = live.has(a.name)
                ? 'is-live'
                : done.has(a.name)
                  ? 'is-done'
                  : used.has(a.name)
                    ? 'is-used'
                    : a.served === false
                      ? 'is-missing'
                      : ''
              return (
                <li key={a.name} className={`board__item ${state}`} title={a.task}>
                  <span className="board__lamp" aria-hidden="true" />
                  <code>{token(a.name)}</code>
                  {live.has(a.name) && <span className="sr-only">running now</span>}
                  {a.served === false && <span className="board__miss">not served</span>}
                </li>
              )
            })}
          </ul>
        </div>
      ))}
    </section>
  )
}
