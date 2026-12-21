import { useEffect, useState } from 'react'
import { Breadcrumb, BreadcrumbItem, InlineNotification, SkeletonText } from '@carbon/react'
import { Launch } from '@carbon/icons-react'
import { getPlaybook } from '../api/client'
import Markdown, { citeRefs } from './Markdown'
import { ConfidenceTag } from './Evidence'
import { Link } from '../lib/router'
import { agentName } from '../lib/format'

// One playbook, whole: a reading column for the playbook, and beside it what its own header
// says about how well it's sourced, with the sources numbered as the text cites them.

function Facts({ p, sources }) {
  const single = p.single_source_claims ?? 0
  return (
    <aside className="playbook__facts" aria-label="About this playbook">
      <dl className="try-head__facts">
        <dt>Specialist</dt>
        <dd>{agentName(p.agent)}</dd>
        <dt>Confidence</dt>
        <dd>
          <ConfidenceTag confidence={p.confidence} />
        </dd>
        {p.updated && (
          <>
            <dt>Updated</dt>
            <dd>{p.updated}</dd>
          </>
        )}
        {p.claims != null && (
          <>
            <dt>Claims</dt>
            <dd>
              {p.claims}
              {p.claims > 0 && `, ${single} from a single source`}
            </dd>
          </>
        )}
        {p.version != null && (
          <>
            <dt>Version</dt>
            <dd>{p.version}</dd>
          </>
        )}
      </dl>
      {sources.length > 0 && (
        <section className="playbook__sources">
          <h2>Sources</h2>
          <ol>
            {sources.map((url) => (
              <li key={url}>
                <a href={url} target="_blank" rel="noreferrer">
                  {url.replace(/^https?:\/\/(www\.)?/, '').replace(/\/$/, '')}
                  <Launch size={12} aria-hidden="true" />
                </a>
              </li>
            ))}
          </ol>
        </section>
      )}
    </aside>
  )
}

// The body without its Sources section, which the facts column numbers instead.
const withoutSources = (body) => body.replace(/\n## Sources\b[\s\S]*?(?=\n## |\s*$)/, '\n')

export default function PlaybookPage({ id }) {
  const [p, setP] = useState(null)
  const [error, setError] = useState(null)
  useEffect(() => {
    let live = true
    setP(null)
    setError(null)
    getPlaybook(id).then(
      (d) => live && setP(d),
      (e) =>
        live &&
        setError(e.status === 404 ? 'No playbook has this address. Pick one from the list.' : e.message),
    )
    window.scrollTo(0, 0)
    return () => {
      live = false
    }
  }, [id])
  const body = p ? withoutSources(p.body) : ''
  const { sources } = citeRefs(body, p?.urls)

  return (
    <article className="workspace playbook">
      <Breadcrumb noTrailingSlash className="playbook__trail">
        <BreadcrumbItem>
          <Link to="/playbooks">Playbooks</Link>
        </BreadcrumbItem>
        {p && <BreadcrumbItem isCurrentPage>{agentName(p.agent)}</BreadcrumbItem>}
      </Breadcrumb>
      {error && (
        <InlineNotification kind="error" lowContrast hideCloseButton title="Not found" subtitle={error} />
      )}
      {!p && !error && <SkeletonText heading paragraph lineCount={10} />}
      {p && (
        <div className="playbook__layout">
          <div className="playbook__main">
            <h1 className="playbook__title">{p.title}</h1>
            {p.confidence === 'low' && (
              <InlineNotification
                kind="warning"
                lowContrast
                hideCloseButton
                title="Low confidence."
                subtitle="Most of its claims rest on one source. Read the source before you act on a claim."
              />
            )}
            <Markdown text={body} cardUrls={p.urls} />
          </div>
          <Facts p={p} sources={sources} />
        </div>
      )}
    </article>
  )
}
