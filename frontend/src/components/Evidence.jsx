import { ENTITY_LABEL, KIND_LABEL, clock } from '../lib/format.js'
import { ExternalLink } from './bits.jsx'

// A report's paragraphs with the sentences sent_gate flagged marked, each titled with what
// sent_link said it mentions.
export function MarkedReport({ text, sentences }) {
  const paras = text.split(/\n\s*\n/).map((p) => p.split(/\s+/).join(' ').trim()).filter(Boolean)
  if (!sentences) return paras.map((p, i) => <p key={i}>{p}</p>)
  let k = 0
  return paras.map((para, i) => {
    const parts = []
    let rest = para
    while (k < sentences.length) {
      const s = sentences[k]
      const at = rest.indexOf(s.text)
      if (at < 0) break
      if (at > 0) parts.push(rest.slice(0, at))
      const named = [...s.techniques.map((t) => `${t.id} ${t.name || ''}`), ...s.tactics.map((t) => `${t.id} ${t.name || ''}`)]
      parts.push(
        s.p_mention >= 0.5 ? (
          <mark key={k} className="mention" title={named.join('\n') || 'Mentions a technique or tactic'}>
            {s.text}
            {named.length > 0 && (
              <span className="mention__ids">
                {[...s.techniques, ...s.tactics].map((t) => t.id).join(' ')}
              </span>
            )}
          </mark>
        ) : (
          <span key={k}>{s.text}</span>
        ),
      )
      rest = rest.slice(at + s.text.length)
      k += 1
    }
    if (rest) parts.push(rest)
    return <p key={i}>{parts}</p>
  })
}

function Conversation({ text }) {
  const lines = text.split('\n').filter(Boolean)
  const first = lines[0]?.split(':')[0]
  return (
    <ol className="convo">
      {lines.map((line, i) => {
        const at = line.indexOf(':')
        const who = at > 0 ? line.slice(0, at) : ''
        return (
          <li key={i} className={who === first ? 'convo__line is-them' : 'convo__line'}>
            <span className="convo__who">{who}</span>
            <span>{at > 0 ? line.slice(at + 1).trim() : line}</span>
          </li>
        )
      })}
    </ol>
  )
}

export default function Evidence({ alert, sentences }) {
  const a = alert.asset || {}
  return (
    <article className="evidence">
      <header className="evidence__head">
        <p className="evidence__meta">
          <span className={`sev sev-${alert.severity}`}>{alert.severity}</span>
          <span>{KIND_LABEL[alert.kind]}</span>
          <span>{alert.source}</span>
          <time dateTime={alert.time}>{clock(alert.time)}</time>
        </p>
        <h1>{alert.title}</h1>
        <p className="evidence__summary">{alert.summary}</p>
      </header>

      <dl className="facts">
        {Object.entries(alert.entity || {}).map(([k, v]) => (
          <div key={k}>
            <dt>{ENTITY_LABEL[k] || k}</dt>
            <dd>{String(v)}</dd>
          </div>
        ))}
        {a.segment && (
          <div>
            <dt>Asset</dt>
            <dd>
              {a.segment}, {a.criticality} criticality{a.internet_facing ? ', internet-facing' : ''}. Owner: {a.owner}.
            </dd>
          </div>
        )}
        <div>
          <dt>Rule</dt>
          <dd>{alert.rule}</dd>
        </div>
      </dl>

      {alert.kind === 'endpoint' && (
        <section>
          <h2>Command lines</h2>
          <ol className="commands">
            {alert.commands.map((c, i) => (
              <li key={i}>
                <pre className="code">{c}</pre>
              </li>
            ))}
          </ol>
        </section>
      )}

      {alert.kind === 'email' && (
        <section>
          <h2>The reported email</h2>
          <div className="mail">
            <dl>
              <div><dt>From</dt><dd>{alert.email.from}</dd></div>
              <div><dt>To</dt><dd>{alert.email.to}</dd></div>
              <div><dt>Subject</dt><dd>{alert.email.subject}</dd></div>
            </dl>
            <p className="mail__body">{alert.email.body}</p>
          </div>
        </section>
      )}

      {alert.kind === 'chat' && (
        <section>
          <h2>The reported conversation</h2>
          <Conversation text={alert.conversation} />
        </section>
      )}

      {alert.kind === 'vuln' && (
        <section>
          <h2>
            <ExternalLink href={`https://nvd.nist.gov/vuln/detail/${alert.cve.id}`}>{alert.cve.id}</ExternalLink>
          </h2>
          <p className="prose">{alert.cve.description}</p>
          <dl className="facts">
            <div><dt>Installed</dt><dd>{alert.cve.product}</dd></div>
            <div><dt>Fixed in</dt><dd>{alert.cve.fixed_in}</dd></div>
          </dl>
        </section>
      )}

      {alert.kind === 'intel' && (
        <section>
          <h2>{alert.report.title}</h2>
          <div className="prose report">
            <MarkedReport text={alert.report.text} sentences={sentences} />
          </div>
        </section>
      )}

      {alert.kind === 'agent' && (
        <section>
          <h2>What the agent was doing</h2>
          <p className="prose">{alert.tool.request}</p>
          <h2>
            What <code>{alert.tool.name}</code> returned
          </h2>
          <pre className="code code--wrap">{alert.tool.output}</pre>
        </section>
      )}

      {alert.raw && (
        <details className="fold">
          <summary>Raw event</summary>
          <pre className="code">{JSON.stringify(alert.raw, null, 2)}</pre>
        </details>
      )}
    </article>
  )
}
