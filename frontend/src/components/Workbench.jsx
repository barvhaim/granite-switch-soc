import { useEffect, useRef, useState } from 'react'
import { Button, InlineLoading, InlineNotification, TextArea, TextInput } from '@carbon/react'
import { Play, Reset, Timer } from '@carbon/icons-react'
import { runTool } from '../api/soc'
import { useStore } from '../lib/store'
import { Link } from '../lib/router'
import { adapterName, ms } from '../lib/format'
import { STEP_TEXT, outcomeOf } from '../lib/triage'
import { TOOLS } from '../lib/tools'
import { ICONS, SwitchView, TimeView, modelPhrase } from './Trace'
import { RequestTrace, StepFinding } from './Findings'
import { MarkedReport } from './AlertEvidence'

// One adapter at a time, on anything pasted: the tools down the left as the playbooks' filters
// sit, the tool's fields and its answer in the middle, and beside them the same switch the
// triage lights, with only this tool's adapters on it.

function toBody(tool, values) {
  const body = {}
  for (const f of tool.fields) {
    const v = values[f.key] ?? ''
    body[f.key] = f.lines
      ? v
          .split('\n')
          .map((x) => x.trim())
          .filter(Boolean)
      : v
  }
  return body
}

function ToolSwitch({ tool, state, modelRepo }) {
  const busy = state.busy
  const done = Boolean(state.result)
  // A tool that runs two adapters at once has both on; the switch's thumb sits on the first.
  // Factuality Correction runs only when Detection flags the text, and Sentence Link only for
  // the sentences Sentence Gate passed.
  const steps = done ? tool.steps(state.result.output) : []
  const called = (id) =>
    id === 'factuality-correction'
      ? steps.some((s) => s.output?.correction_trace)
      : id === 'sent_link'
        ? steps.some((s) => s.output?.link_calls > 0)
        : done
  const positions = tool.adapters.map((id) => ({
    id,
    name: adapterName(id),
    status: busy ? 'on' : called(id) ? 'used' : 'idle',
  }))
  const at = busy || done ? tool.adapters[0] : null
  // Two adapters on the same input run at once, so the call's time is theirs together.
  const together = tool.adapters.length > 1
  return (
    <SwitchView
      kind={at ? 'adapter' : 'rest'}
      busy={busy}
      at={at}
      stood={0}
      index={at ? 0 : -1}
      positions={positions}
      lede={
        <>
          {modelPhrase(modelRepo)}. This tool switches on {tool.adapters.length === 1 ? 'one adapter' : 'these adapters'} in
          it.
        </>
      }
      said={
        busy
          ? `On now: ${tool.adapters.map(adapterName).join(' and ')}`
          : done
            ? 'Done. Another tool switches on another adapter, in the same model.'
            : 'Run the tool to switch it on.'
      }
    >
      <TimeView
        parts={state.result ? [{ id: tool.name, title: tool.title, kind: together ? 'together' : 'adapter', ms: state.result.duration_ms }] : []}
        kinds={{ adapter: 'Adapter call', together: `${tool.adapters.length} adapters, called at once` }}
        live={false}
        empty={busy ? 'The time shows once the call returns.' : 'The call’s time shows here once it runs.'}
      />
    </SwitchView>
  )
}

export default function Workbench({ name }) {
  const { config, setTool } = useStore()
  const tool = TOOLS.find((t) => t.name === name) || TOOLS[0]
  const [values, setValues] = useState(() => ({ ...tool.sample }))
  const [state, setState] = useState({ busy: false, result: null, error: '' })
  const controller = useRef(null)

  useEffect(() => {
    controller.current?.abort()
    setValues({ ...tool.sample })
    setState({ busy: false, result: null, error: '' })
  }, [tool])

  useEffect(() => () => controller.current?.abort(), [])

  // The header's mark lights with the tool's adapter while it runs.
  useEffect(() => {
    setTool({ at: state.busy ? tool.adapters[0] : null, busy: state.busy })
  }, [state.busy, tool, setTool])

  const run = async () => {
    controller.current?.abort()
    const c = new AbortController()
    controller.current = c
    setState({ busy: true, result: null, error: '' })
    try {
      const result = await runTool(tool.name, toBody(tool, values), c.signal)
      setState({ busy: false, result, error: '' })
    } catch (e) {
      if (e.name !== 'AbortError') setState({ busy: false, result: null, error: e.message })
    }
  }

  const steps = state.result ? tool.steps(state.result.output) : []
  const titleOf = (id) => tool.titles?.[id] ?? STEP_TEXT[id]?.title ?? id
  const sentences = tool.name === 'report' && state.result?.output.sentences.sentences
  const [tone, said] = steps.length ? (outcomeOf(steps[0].step, steps[0].output, 'endpoint') ?? ['pass', '']) : []
  const Icon = ICONS[tone] ?? ICONS.pass

  return (
    <div className="ask soc-bench">
      <div className="ask__main soc-bench__main">
        <header className="page-head">
          <div className="page-head__text">
            <h1 className="page-head__title">Workbench</h1>
            <p className="page-head__lede">
              One adapter at a time, on anything you paste. The triage calls each of these on an alert; here you can
              try it on your own data.
            </p>
          </div>
        </header>
        <div className="playbooks__layout">
          <nav className="playbooks__facets soc-bench__tools" aria-labelledby="soc-tools-title">
            <div>
            <h2 className="facet-list__legend" id="soc-tools-title">
              Tools
            </h2>
            <ul>
              {TOOLS.map((t) => (
                <li key={t.name}>
                  <Link
                    to={`/workbench/${t.name}`}
                    className="soc-bench__tool"
                    aria-current={t.name === tool.name ? 'page' : undefined}
                  >
                    <span className="soc-bench__tool-name">{t.title}</span>
                    <span className="soc-bench__tool-by">{t.adapters.map(adapterName).join(', ')}</span>
                  </Link>
                </li>
              ))}
            </ul>
            </div>
          </nav>

          <section className="playbooks__main soc-bench__panel" aria-labelledby="soc-tool-title">
            <h2 className="soc-bench__title" id="soc-tool-title">
              {tool.title}
            </h2>
            <p className="soc-bench__blurb">{tool.blurb}</p>
            <form
              className="soc-bench__form"
              onSubmit={(e) => {
                e.preventDefault()
                run()
              }}
            >
              {tool.fields.map((f) =>
                f.input ? (
                  <TextInput
                    key={f.key}
                    id={`tool-${f.key}`}
                    labelText={f.label}
                    value={values[f.key] ?? ''}
                    onChange={(e) => setValues({ ...values, [f.key]: e.target.value })}
                  />
                ) : (
                  <TextArea
                    key={f.key}
                    id={`tool-${f.key}`}
                    labelText={f.label}
                    rows={f.rows}
                    value={values[f.key] ?? ''}
                    onChange={(e) => setValues({ ...values, [f.key]: e.target.value })}
                    spellCheck={false}
                  />
                ),
              )}
              <div className="soc-bench__actions">
                <Button type="submit" kind="primary" size="md" renderIcon={Play} disabled={state.busy || !config?.model_enabled}>
                  Run
                </Button>
                <Button kind="ghost" size="md" renderIcon={Reset} onClick={() => setValues({ ...tool.sample })}>
                  Reset the sample
                </Button>
              </div>
              {config && !config.model_enabled && (
                <InlineNotification
                  kind="warning"
                  lowContrast
                  hideCloseButton
                  title="No model is set up here yet"
                  subtitle="Set ENDPOINT_URL and MODEL_REPO on the server to run the tools."
                />
              )}
            </form>

            {(state.busy || state.result || state.error) && (
              <div className="ask-msg ask-msg--ai soc-bench__reply" aria-live="polite">
                <img className="ask-msg__avatar" src="/granite-cubes.svg" alt="" width="24" height="24" />
                <div className="ask-msg__body">
                  <div className="ask-msg__head">
                    <span className="ask-msg__label">Granite Switch</span>
                  </div>
                  {state.busy && (
                    <div className="ask-status ask-tone--running">
                      <InlineLoading
                        description={`Calling the model with ${tool.adapters.map(adapterName).join(' and ')} on…`}
                      />
                    </div>
                  )}
                  {state.error && <p className="try-call__error">{state.error}</p>}
                  {state.result && (
                    <>
                      <div className={`ask-status ask-tone--${tone}`}>
                        <Icon size={16} className="ask-status__icon" aria-hidden="true" />
                        <span className="ask-status__text">{said}</span>
                        <span className="ask-status__time">
                          <Timer size={16} aria-hidden="true" />
                          {ms(state.result.duration_ms)}
                        </span>
                      </div>
                      <ul className="try-calls soc-bench__steps">
                        {steps.map((s) => (
                          <li key={s.step} className="try-call try-call--completed">
                            <div className="try-call__head">
                              <span className="try-call__title">{titleOf(s.step)}</span>
                              <span className="try-call__adapter">
                                {s.output?.trace?.adapter ? adapterName(s.output.trace.adapter) : tool.adapters.map(adapterName).join(', ')}
                              </span>
                            </div>
                            <StepFinding id={s.step} o={s.output} kind="endpoint" />
                            {[s.output?.trace, s.output?.correction_trace].filter(Boolean).map((t, i) => (
                              <RequestTrace key={i} trace={t} />
                            ))}
                          </li>
                        ))}
                      </ul>
                      {sentences && (
                        <div className="soc-evidence__text soc-report soc-bench__report">
                          <MarkedReport text={values.text} sentences={sentences} />
                        </div>
                      )}
                    </>
                  )}
                </div>
              </div>
            )}
          </section>
        </div>
      </div>

      <aside className="ask-trace" aria-label="Granite Switch, this tool">
        <ToolSwitch tool={tool} state={state} modelRepo={config?.model_repo} />
        <div className="ask-trace__foot">
          <p className="ask-trace__fine">
            Every tool is a call to the same model. The <Link to="/adapters">adapters page</Link> lists all of them.
          </p>
        </div>
      </aside>
    </div>
  )
}
