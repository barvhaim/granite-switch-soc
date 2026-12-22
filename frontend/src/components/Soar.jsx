import { useCallback, useEffect, useState } from 'react'
import { Button, InlineLoading, InlineNotification, Tag } from '@carbon/react'
import { Launch, Send } from '@carbon/icons-react'
import { getSoarActivity, getSoarSamples, trySoarSample } from '../api/soc'
import { useStore } from '../lib/store'
import { KIND_LABEL, ms, pct, verdictLabel } from '../lib/format'
import { shortAction } from '../lib/triage'
import { CopyButton } from './Investigation'
import { ObservableList, ResponsePlan } from './Response'

// The portal as a step in a SOAR playbook (backend/app/soar.py): send a sample case the way a
// SOAR holds it and see what the playbook gets back, connect a real one, and watch its calls.

const SOURCE_LABEL = {
  thehive: 'TheHive',
  xsoar: 'Cortex XSOAR',
  splunk_soar: 'Splunk SOAR',
  generic: 'Plain JSON',
  portal: 'Portal alert',
}

const INTEGRATIONS = [
  { dir: 'thehive-cortex', name: 'TheHive and Cortex', what: 'Two responders, for a case and for an alert, that triage it, tag it and add its observables.' },
  { dir: 'xsoar', name: 'Cortex XSOAR', what: 'An integration with a triage command and an observables command, and a playbook that branches on the response plan.' },
  { dir: 'splunk-soar', name: 'Splunk SOAR', what: 'An app with a triage action on a container and its artifacts.' },
  { dir: 'qradar-soar', name: 'QRadar SOAR', what: 'A function for an app built with resilient-sdk.' },
  { dir: 'shuffle', name: 'Shuffle', what: 'An app, or import openapi.json as one.' },
  { dir: 'http', name: 'Tines, n8n, Sentinel', what: 'One HTTP request with a bearer header.' },
]

function Outcome({ out }) {
  const v = out.verdict
  const a = out.next_action
  return (
    <p className="soc-soar__outcome">
      {v ? (
        <>
          <strong>{verdictLabel(out.kind, v.key)}</strong>, {pct(v.probability)}
        </>
      ) : (
        <strong>No verdict</strong>
      )}
      {a && <span> · {shortAction(a.label)}</span>}
    </p>
  )
}

export function SoarResponse({ out }) {
  if (out.status === 'error') {
    return <InlineNotification kind="error" lowContrast hideCloseButton title="The run stopped" subtitle={out.error} />
  }
  return (
    <div className="soc-soar__response">
      <Outcome out={out} />
      <ObservableList result={out.observables ? { method: out.observables.method, observables: out.observables.items } : null} />
      <ResponsePlan actions={out.response.actions} title="The response plan" />
      {out.tags.length > 0 && (
        <p className="soc-soar__tags" aria-label="Tags for the case">
          {out.tags.map((t) => (
            <Tag key={t} size="sm" type="cool-gray">
              {t}
            </Tag>
          ))}
        </p>
      )}
      <details className="soc-raw">
        <summary className="ask-link">The JSON the playbook gets</summary>
        <div className="soc-soar__json">
          <CopyButton text={JSON.stringify(out, null, 2)} label="Copy the JSON" />
          <pre className="ask-msg__alert">{JSON.stringify(out, null, 2)}</pre>
        </div>
      </details>
    </div>
  )
}

function Sample({ s, onSent }) {
  const [state, setState] = useState({ busy: false, out: null, error: '' })
  const send = async () => {
    setState({ busy: true, out: null, error: '' })
    try {
      const out = await trySoarSample(s.id)
      setState({ busy: false, out, error: '' })
      onSent()
    } catch (e) {
      setState({ busy: false, out: null, error: e.message })
    }
  }
  return (
    <li className="soc-soar__sample">
      <div className="soc-soar__sample-head">
        <div>
          <p className="soc-soar__sample-title">{s.label}</p>
          <p className="soc-soar__sample-about">{s.about}</p>
        </div>
        {state.busy ? (
          <InlineLoading description="Running its pipeline" className="soc-soar__busy" />
        ) : (
          <Button kind="tertiary" size="sm" renderIcon={Send} onClick={send}>
            {state.out ? 'Send again' : 'Send'}
          </Button>
        )}
      </div>
      {state.error && <InlineNotification kind="error" lowContrast hideCloseButton title="Not sent" subtitle={state.error} />}
      {state.out && <SoarResponse out={state.out} />}
    </li>
  )
}

function Activity({ items }) {
  const [open, setOpen] = useState(null)
  if (!items.length) return <p className="queue__none">No calls yet. Send a sample case, or point a SOAR at the endpoint.</p>
  return (
    <ul className="soc-soar__calls">
      {items.map((e, i) => {
        const key = `${e.at}-${e.case_id}-${i}`
        const shown = open === key
        return (
          <li key={key} className="soc-soar__call">
            <button
              type="button"
              className="soc-soar__call-row"
              aria-expanded={e.response ? shown : undefined}
              disabled={!e.response}
              onClick={() => setOpen(shown ? null : key)}
            >
              <span className="soc-soar__call-case">
                <code>{e.case_id}</code> {e.title && <span className="soc-soar__call-title">{e.title}</span>}
              </span>
              <span>{SOURCE_LABEL[e.source] || e.source}</span>
              <span>{KIND_LABEL[e.kind] || e.kind}</span>
              <span>{e.status === 'error' ? 'Stopped' : verdictLabel(e.kind, e.verdict) || '—'}</span>
              <span>
                <Tag size="sm" type={e.automation === 'auto' ? 'green' : 'purple'}>
                  {e.automation === 'auto' ? 'Auto' : 'Needs approval'}
                </Tag>
              </span>
              <span className="soc-soar__call-time">{ms(e.duration_ms)}</span>
            </button>
            {shown && e.response && <SoarResponse out={e.response} />}
          </li>
        )
      })}
    </ul>
  )
}

export default function Soar() {
  const { config } = useStore()
  const [samples, setSamples] = useState([])
  const [feed, setFeed] = useState({ items: [], auth: 'none' })
  const [error, setError] = useState('')
  const refresh = useCallback(() => getSoarActivity().then(setFeed).catch(() => {}), [])
  useEffect(() => {
    getSoarSamples()
      .then((d) => setSamples(d.samples))
      .catch((e) => setError(e.message))
    refresh()
    const t = setInterval(refresh, 15000)
    return () => clearInterval(t)
  }, [refresh])
  const base = typeof window === 'undefined' ? '' : window.location.origin
  const repo = config?.github_url ? `${config.github_url.replace(/\/$/, '')}/tree/main/integrations` : ''

  return (
    <div className="workspace soc-soar">
      <header className="page-head">
        <div className="page-head__text">
          <h1 className="page-head__title">SOAR</h1>
          <p className="page-head__lede">
            Run this triage as a step in a SOAR playbook. A case goes in the way TheHive, Cortex XSOAR or Splunk SOAR
            holds it, and comes back with a verdict, its observables marked as the attacker’s or not, and a response
            plan. An action is marked auto only when no check argues against it.
          </p>
        </div>
        <dl className="page-head__facts">
          <div>
            <dt>Endpoint</dt>
            <dd>
              <code>POST /api/soar/v1/triage</code>
            </dd>
          </div>
          <div>
            <dt>Key</dt>
            <dd>{feed.auth === 'bearer' ? 'Bearer token required' : 'None set'}</dd>
          </div>
        </dl>
      </header>

      {error && <InlineNotification kind="error" lowContrast hideCloseButton title="Couldn’t load the samples" subtitle={error} />}

      <section className="soc-soar__section" aria-labelledby="soar-try">
        <h2 id="soar-try" className="soc-section__title">
          Send a sample case
        </h2>
        <ul className="soc-soar__samples">
          {samples.map((s) => (
            <Sample key={s.id} s={s} onSent={refresh} />
          ))}
        </ul>
      </section>

      <section className="soc-soar__section" aria-labelledby="soar-calls">
        <h2 id="soar-calls" className="soc-section__title">
          Recent calls
        </h2>
        {feed.auth === 'bearer' && (
          <p className="soc-soar__hint">A SOAR’s own cases show here as an id and an outcome only.</p>
        )}
        <Activity items={feed.items} />
      </section>

      <section className="soc-soar__section" aria-labelledby="soar-connect">
        <h2 id="soar-connect" className="soc-section__title">
          Connect a SOAR
        </h2>
        <pre className="ask-msg__alert soc-soar__curl">{`curl -X POST ${base}/api/soar/v1/triage \\
  -H "Authorization: Bearer $SOAR_API_KEY" -H "Content-Type: application/json" \\
  -d '{"source": "thehive", "case": { ...the alert or case... }}'`}</pre>
        <p className="soc-soar__hint">
          How to install each one, what it writes back and what has been tested:{' '}
          {repo ? (
            <a href={`${repo}#readme`} target="_blank" rel="noreferrer">
              integrations/README.md <Launch size={12} aria-label="opens in a new tab" />
            </a>
          ) : (
            <code>integrations/README.md</code>
          )}
          .
        </p>
        <ul className="soc-soar__integrations">
          {INTEGRATIONS.map((x) => (
            <li key={x.dir}>
              <p className="soc-soar__sample-title">
                {repo ? (
                  <a href={`${repo}/${x.dir}`} target="_blank" rel="noreferrer">
                    {x.name} <Launch size={12} aria-label="opens in a new tab" />
                  </a>
                ) : (
                  x.name
                )}
              </p>
              <p className="soc-soar__sample-about">{x.what}</p>
            </li>
          ))}
        </ul>
      </section>
    </div>
  )
}
