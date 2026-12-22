import { Launch } from '@carbon/icons-react'
import { ENTITY_LABEL, KIND_LABEL, clock } from '../lib/format'

// The alert as it reached the queue, in the conversation's place for what the analyst
// brought: the rule that fired and the evidence under it, a block per kind of alert.

// A report's paragraphs with the sentences Sentence Gate flagged marked, each titled with
// what Sentence Link said it mentions.
export function MarkedReport({ text, sentences }) {
  const paras = text
    .split(/\n\s*\n/)
    .map((p) => p.split(/\s+/).join(' ').trim())
    .filter(Boolean)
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
      const named = [...s.techniques, ...s.tactics]
      parts.push(
        s.p_mention >= 0.5 ? (
          <mark
            key={k}
            className="soc-mention"
            title={named.map((t) => `${t.id} ${t.name || ''}`).join('\n') || 'Mentions a technique or tactic'}
          >
            {s.text}
            {named.length > 0 && <span className="soc-mention__ids">{named.map((t) => t.id).join(' ')}</span>}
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
    <ol className="soc-convo">
      {lines.map((line, i) => {
        const at = line.indexOf(':')
        const who = at > 0 ? line.slice(0, at) : ''
        return (
          <li key={i} className={who === first ? 'soc-convo__line soc-convo__line--them' : 'soc-convo__line'}>
            <span className="soc-convo__who">{who}</span>
            <span>{at > 0 ? line.slice(at + 1).trim() : line}</span>
          </li>
        )
      })}
    </ol>
  )
}

function Facts({ alert }) {
  const a = alert.asset || {}
  const rows = [
    ...Object.entries(alert.entity || {}).map(([k, v]) => [ENTITY_LABEL[k] || k, String(v), true]),
    a.segment && [
      'Asset',
      `${a.segment}, ${a.criticality} criticality${a.internet_facing ? ', internet-facing' : ''}. Owner: ${a.owner}.`,
    ],
    ['Rule', alert.rule],
  ].filter(Boolean)
  return (
    <dl className="soc-facts">
      {rows.map(([k, v, code]) => (
        <div key={k} className="soc-facts__row">
          <dt>{k}</dt>
          <dd>{code ? <code>{v}</code> : v}</dd>
        </div>
      ))}
    </dl>
  )
}

export function alertLabel(alert) {
  return `${alert.source}, ${KIND_LABEL[alert.kind]?.toLowerCase() ?? alert.kind} alert`
}

export default function AlertEvidence({ alert, sentences }) {
  return (
    <div className="ask-msg ask-msg--alert">
      <p className="ask-msg__label">
        {alertLabel(alert)}
        <span className="ask-msg__time">
          <time dateTime={alert.time}>{clock(alert.time)}</time>
        </span>
      </p>
      <div className="ask-msg__bubble ask-msg__bubble--alert soc-evidence">
        <h2 className="ask-msg__ask">{alert.summary}</h2>
        <Facts alert={alert} />

        {alert.kind === 'endpoint' && (
          <section className="soc-evidence__part">
            <h3 className="soc-evidence__label">Command lines</h3>
            <pre className="ask-msg__alert">{alert.commands.join('\n')}</pre>
          </section>
        )}

        {alert.kind === 'email' && (
          <section className="soc-evidence__part">
            <h3 className="soc-evidence__label">The reported email</h3>
            <dl className="soc-facts soc-facts--mail">
              {['from', 'to', 'subject'].map((k) => (
                <div key={k} className="soc-facts__row">
                  <dt>{k[0].toUpperCase() + k.slice(1)}</dt>
                  <dd>{alert.email[k]}</dd>
                </div>
              ))}
            </dl>
            <pre className="ask-msg__alert soc-evidence__prose">{alert.email.body}</pre>
          </section>
        )}

        {alert.kind === 'chat' && (
          <section className="soc-evidence__part">
            <h3 className="soc-evidence__label">The reported conversation</h3>
            <Conversation text={alert.conversation} />
          </section>
        )}

        {alert.kind === 'vuln' && (
          <section className="soc-evidence__part">
            <h3 className="soc-evidence__label">
              <a className="soc-ref" href={`https://nvd.nist.gov/vuln/detail/${alert.cve.id}`} target="_blank" rel="noreferrer">
                <code className="soc-ref__id">{alert.cve.id}</code>
                <Launch size={12} aria-label="opens in a new tab" />
              </a>
            </h3>
            <p className="soc-evidence__text">{alert.cve.description}</p>
            <dl className="soc-facts">
              <div className="soc-facts__row">
                <dt>Installed</dt>
                <dd>{alert.cve.product}</dd>
              </div>
              <div className="soc-facts__row">
                <dt>Fixed in</dt>
                <dd>{alert.cve.fixed_in}</dd>
              </div>
            </dl>
          </section>
        )}

        {alert.kind === 'intel' && (
          <section className="soc-evidence__part">
            <h3 className="soc-evidence__label">{alert.report.title}</h3>
            <div className="soc-evidence__text soc-report">
              <MarkedReport text={alert.report.text} sentences={sentences} />
            </div>
          </section>
        )}

        {alert.kind === 'network' && (
          <section className="soc-evidence__part">
            <h3 className="soc-evidence__label">Events</h3>
            <pre className="ask-msg__alert">{alert.events.join('\n')}</pre>
          </section>
        )}

        {alert.kind === 'agent' && (
          <section className="soc-evidence__part">
            <h3 className="soc-evidence__label">What the agent was asked</h3>
            <p className="soc-evidence__text">{alert.tool.request}</p>
            <h3 className="soc-evidence__label">
              What <code>{alert.tool.name}</code> returned
            </h3>
            <pre className="ask-msg__alert">{alert.tool.output}</pre>
          </section>
        )}

        {alert.raw && (
          <details className="soc-raw">
            <summary className="ask-link">Raw event</summary>
            <pre className="ask-msg__alert">{JSON.stringify(alert.raw, null, 2)}</pre>
          </details>
        )}
      </div>
    </div>
  )
}
