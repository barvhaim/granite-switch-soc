import { useEffect, useRef } from 'react'
import { Button, IconButton, Tag } from '@carbon/react'
import { Close, Launch } from '@carbon/icons-react'
import Markdown, { citeRefs } from './Markdown'
import { decorate } from './Decorator'
import { Link } from '../lib/router'
import { CONFIDENCE_TAG, agentName, sectionName } from '../lib/format'

// IBM Security's side panel: it slides in over the right of the page with its title fixed at
// the top and its actions at the foot, and the body scrolls between them. The conversation
// opens two things in it, a passage an answer drew on and how a question ran, one at a time.

export function ConfidenceTag({ confidence, size = 'sm' }) {
  return (
    <Tag type={CONFIDENCE_TAG[confidence] ?? 'gray'} size={size}>
      {confidence === 'unrated' ? 'Unrated' : `${confidence[0].toUpperCase()}${confidence.slice(1)} confidence`}
    </Tag>
  )
}

// Focus moves to Close when it opens, and back to what opened it when it closes; Escape
// closes it.
export function SidePanel({ where, title, wide = false, onClose, foot, bodyRef, children }) {
  const closeRef = useRef(null)
  const opener = useRef(null)
  useEffect(() => {
    opener.current = document.activeElement
    return () => opener.current?.focus?.()
  }, [])
  useEffect(() => {
    closeRef.current?.focus()
  }, [title])
  useEffect(() => {
    const onKey = (event) => event.key === 'Escape' && onClose()
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [onClose])
  return (
    <aside
      className={wide ? 'evidence evidence--wide' : 'evidence'}
      role="dialog"
      aria-modal="false"
      aria-labelledby="evidence-title"
    >
      <header className="evidence__head">
        <div className="evidence__heading">
          <p className="evidence__where">{where}</p>
          <h2 className="evidence__title" id="evidence-title">
            {title}
          </h2>
        </div>
        <IconButton ref={closeRef} kind="ghost" size="lg" label="Close" align="bottom-end" onClick={onClose}>
          <Close />
        </IconButton>
      </header>
      <div className="evidence__body" ref={bodyRef}>
        {children}
      </div>
      <footer className={`evidence__foot${foot ? '' : ' evidence__foot--one'}`}>
        <Button kind="secondary" size="lg" onClick={onClose}>
          Close
        </Button>
        {foot}
      </footer>
    </aside>
  )
}

// A passage, verbatim from its playbook section, its detection queries and card citations
// included. The model summarizes; this is what an analyst copies.
export default function Evidence({ doc, quotes = [], onClose }) {
  if (!doc) return null
  const { sources } = citeRefs(doc.raw ?? '', doc.card_urls)
  return (
    <SidePanel
      where={`Passage ${doc.n}, ${sectionName(doc)}`}
      title={doc.title}
      onClose={onClose}
      foot={
        <Button kind="primary" size="lg" as={Link} to={`/playbooks/${doc.playbook}`}>
          Open the playbook
        </Button>
      }
    >
      <div className="evidence__tags">
        <Tag type="cool-gray" size="sm">
          {agentName(doc.agent)}
        </Tag>
        <ConfidenceTag confidence={doc.confidence} />
        {doc.updated && (
          <Tag type="outline" size="sm">
            Updated {doc.updated}
          </Tag>
        )}
      </div>
      {doc.confidence === 'low' && (
        <p className="evidence__note">
          Its specialist rated this playbook low confidence: most of its claims rest on one
          source. Check the source before acting on it.
        </p>
      )}
      {quotes.length > 0 && (
        <section className="evidence__cited" aria-labelledby="evidence-cited">
          <h3 id="evidence-cited">The answer cites it for</h3>
          {quotes.map((q) => (
            <blockquote key={q}>{decorate(q)}</blockquote>
          ))}
        </section>
      )}
      <section className="evidence__section" aria-labelledby="evidence-section">
        <h3 id="evidence-section">
          {doc.parts > 1 ? 'This part of the section' : 'The section'}, as the playbook has it
        </h3>
        <Markdown text={doc.raw} cardUrls={doc.card_urls} className="prose md md--panel" />
      </section>
      {sources.length > 0 && (
        <section className="evidence__sources" aria-labelledby="evidence-sources">
          <h3 id="evidence-sources">Sources</h3>
          <ol>
            {sources.map((url) => (
              <li key={url}>
                <a href={url} target="_blank" rel="noreferrer">
                  {url.replace(/^https?:\/\//, '')}
                  <Launch size={12} aria-hidden="true" />
                </a>
              </li>
            ))}
          </ol>
        </section>
      )}
    </SidePanel>
  )
}
