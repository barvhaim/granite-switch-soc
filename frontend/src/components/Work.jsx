import { Fragment, useEffect, useId, useMemo, useState } from 'react'
import { Button, SkeletonText, Tab, TabList, TabPanel, TabPanels, Tabs } from '@carbon/react'
import { ChevronDown } from '@carbon/icons-react'
import { getPlaybook } from '../api/client'
import { Link } from '../lib/router'
import { nextSteps, playbooksOf, workOf } from '../lib/playbook'
import { decorate } from './Decorator'
import { QueryBlock } from './Markdown'
import { plural } from '../lib/format'

// Under an answer, what to do with it, from the playbook it leans on: the next steps, the
// mistakes to avoid, and the queries and rules to run. Each is the playbook's own text, so the
// model wrote none of it.

const SHOWN = 5

// Each playbook once a session: a conversation's answers often lean on the same one.
const loaded = new Map()
export const forgetPlaybooks = () => loaded.clear()

function usePlaybook(id) {
  const [state, setState] = useState({ id: null })
  useEffect(() => {
    if (!id) return undefined
    let live = true
    let entry = loaded.get(id)
    if (!entry) {
      entry = getPlaybook(id)
      loaded.set(id, entry)
      // A failed load isn't kept, so the next answer that cites it tries again.
      entry.catch(() => loaded.delete(id))
    }
    entry.then(
      (data) => live && setState({ id, data }),
      (error) => live && setState({ id, error }),
    )
    return () => {
      live = false
    }
  }, [id])
  return state.id === id ? state : { id }
}

// A line of the playbook: its bold lead, inline code and ids as the answer shows them.
function Inline({ text }) {
  return text.split(/\*\*(.+?)\*\*/).map((part, i) =>
    i % 2 ? <strong key={i}>{decorate(part, `b${i}`)}</strong> : <Fragment key={i}>{decorate(part, `t${i}`)}</Fragment>,
  )
}

function More({ open, total, noun, onToggle }) {
  if (total <= SHOWN) return null
  return (
    <Button kind="ghost" size="sm" className="ask-work__more" aria-expanded={open} onClick={onToggle}>
      {open ? 'Show fewer' : `Show all ${plural(total, noun.one, noun.many)}`}
    </Button>
  )
}

// The first few steps, one line each: what to do. A step with more to it opens to show how,
// and the rest of the steps are in the playbook, a link away.
const FIRST_STEPS = 3

function Step({ n, step }) {
  const [open, setOpen] = useState(false)
  const id = useId()
  const rest = step.rest && step.rest[0].toUpperCase() + step.rest.slice(1)
  const more = Boolean(rest || step.points.length)
  const head = (
    <>
      <span className="ask-nstep__n">{n}</span>
      <span className="ask-nstep__lead">
        <Inline text={step.lead} />
      </span>
    </>
  )
  return (
    <li className={`ask-nstep${open ? ' ask-nstep--open' : ''}`}>
      {more ? (
        <button type="button" className="ask-nstep__head" aria-expanded={open} aria-controls={id} onClick={() => setOpen(!open)}>
          {head}
          <ChevronDown size={16} className="ask-nstep__chevron" aria-hidden="true" />
        </button>
      ) : (
        <div className="ask-nstep__head">{head}</div>
      )}
      {more && open && (
        <div id={id} className="ask-nstep__body">
          {rest && (
            <p>
              <Inline text={rest} />
            </p>
          )}
          {step.points.length > 0 && (
            <ul>
              {step.points.map((point, i) => (
                <li key={i}>
                  <Inline text={point} />
                </li>
              ))}
            </ul>
          )}
        </div>
      )}
    </li>
  )
}

function Steps({ book, steps }) {
  return (
    <div className="ask-work__panel">
      <ol className="ask-nsteps">
        {steps.slice(0, FIRST_STEPS).map((step, i) => (
          <Step key={`${book.id}:${i}`} n={i + 1} step={step} />
        ))}
      </ol>
      {steps.length > FIRST_STEPS && (
        <Link to={`/playbooks/${book.id}`} className="ask-work__all">
          See all {steps.length} steps in the playbook
        </Link>
      )}
    </div>
  )
}

function Pitfalls({ pitfalls }) {
  const [all, setAll] = useState(false)
  return (
    <div className="ask-work__panel">
      <ul className="ask-pitfalls">
        {(all ? pitfalls : pitfalls.slice(0, SHOWN)).map((item, i) => (
          <li key={i}>
            <Inline text={item.text} />
          </li>
        ))}
      </ul>
      <More open={all} total={pitfalls.length} noun={{ one: 'pitfall', many: 'pitfalls' }} onToggle={() => setAll(!all)} />
    </div>
  )
}

function Queries({ book, queries, onShowDoc }) {
  return (
    <div className="ask-work__panel">
      <p className="ask-work__note">
        Verbatim from the playbook, not written by the model. Test each against your own data
        before you deploy it.
      </p>
      {queries.map((q, i) => {
        const passage = book.docs.find((d) => d.section === q.section)
        return (
          <figure key={i} className="ask-query">
            <QueryBlock lang={q.lang} text={q.text} rows={10} />
            <figcaption>
              {passage ? (
                <button type="button" className="ask-query__from" onClick={() => onShowDoc(passage.id)}>
                  From {q.section}, passage {passage.n}
                </button>
              ) : (
                <span className="ask-query__in">From {q.section}</span>
              )}
            </figcaption>
          </figure>
        )
      })}
    </div>
  )
}

export default function Work({ documents, citations, onShowDoc }) {
  const books = useMemo(() => playbooksOf(documents, citations), [documents, citations])
  const [pick, setPick] = useState(null)
  const book = books.find((b) => b.id === pick) ?? books[0]
  const { data, error } = usePlaybook(book?.id)
  const work = useMemo(() => (data?.body ? workOf(data.body) : null), [data])
  const headId = useId()
  if (!book || error) return null
  const others = books.filter((b) => b.id !== book.id)
  const steps = work ? nextSteps(work) : []
  const tabs = work
    ? [
        steps.length && { id: 'steps', label: 'Next steps', panel: <Steps book={book} steps={steps} /> },
        work.pitfalls.length && { id: 'pitfalls', label: 'Pitfalls', panel: <Pitfalls pitfalls={work.pitfalls} /> },
        work.queries.length && {
          id: 'queries',
          label: 'Queries and rules',
          panel: <Queries book={book} queries={work.queries} onShowDoc={onShowDoc} />,
        },
      ].filter(Boolean)
    : []
  if (work && !tabs.length) return null
  return (
    <section className="ask-work" aria-labelledby={headId}>
      <div className="ask-work__head">
        <h3 className="ask-work__title" id={headId}>
          Work it from{' '}
          <Link to={`/playbooks/${book.id}`} className="ask-work__book">
            {book.title}
          </Link>
        </h3>
        {others.length > 0 && (
          <p className="ask-work__others">
            Also cited:{' '}
            {others.map((b, i) => (
              <Fragment key={b.id}>
                {i > 0 && ', '}
                <button type="button" className="ask-work__switch" onClick={() => setPick(b.id)}>
                  {b.title}
                </button>
              </Fragment>
            ))}
          </p>
        )}
      </div>
      {!work ? (
        <SkeletonText paragraph lineCount={3} />
      ) : (
        <Tabs key={book.id}>
          <TabList aria-label={`From ${book.title}`} className="ask-work__tabs">
            {tabs.map((t) => (
              <Tab key={t.id}>{t.label}</Tab>
            ))}
          </TabList>
          <TabPanels>
            {tabs.map((t) => (
              <TabPanel key={t.id} className="ask-work__tabpanel">
                {t.panel}
              </TabPanel>
            ))}
          </TabPanels>
        </Tabs>
      )}
    </section>
  )
}
