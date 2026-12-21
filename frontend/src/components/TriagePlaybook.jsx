import { useEffect, useLayoutEffect, useMemo, useRef, useState } from 'react'
import { Handle, MarkerType, Position, ReactFlow, ReactFlowProvider, useReactFlow } from '@xyflow/react'
import '@xyflow/react/dist/base.css'
import { Tag } from '@carbon/react'
import { ChevronRight } from '@carbon/icons-react'
import { adapterName, ms, plural, span } from '../lib/format'
import { calledAdapters, stepView, usageOf } from '../lib/triage'
import { FLOW, STEP_LABEL, pipelineOf } from '../lib/pipeline'
import { ICONS, useTicking } from './Trace'

// The triage as a pipeline, live: each step its status and a word or two, the link into the
// running one moving. What a step found, the adapter it switched on and its time are on the
// step (hover it, or open it in the run panel), so the row stays quiet.

const RUN_TAG = {
  running: ['blue', 'Running'],
  done: ['green', 'Completed'],
  stopped: ['warm-gray', 'Stopped'],
  error: ['red', 'Failed'],
}

function StepNode({ id, data }) {
  const { label, status, about, onPick } = data
  const Status = ICONS[status] ?? ICONS.waiting
  const className = `soc-flow-node soc-flow-node--${status}${onPick ? ' soc-flow-node--pick' : ''}`
  const body = (
    <>
      <Status size={20} className="soc-flow-node__icon" aria-hidden="true" />
      <span className="soc-flow-node__label">{label}</span>
    </>
  )
  return (
    <>
      <Handle type="target" position={Position.Left} id="l" className="soc-flow-handle" />
      <Handle type="target" position={Position.Top} id="t" className="soc-flow-handle" />
      {onPick ? (
        <button
          type="button"
          className={className}
          title={about}
          aria-label={`${about}. Open it in the run panel`}
          onClick={() => onPick(id)}
        >
          {body}
        </button>
      ) : (
        <div className={className} title={about} role="img" aria-label={about}>
          {body}
        </div>
      )}
      <Handle type="source" position={Position.Right} id="r" className="soc-flow-handle" />
      <Handle type="source" position={Position.Bottom} id="b" className="soc-flow-handle" />
    </>
  )
}

const NODE_TYPES = { step: StepNode }
const EDGE_COLOR = { idle: '#6f6f6f', live: '#4589ff', done: '#8d8d8d' }
const NOTHING = () => {}

function Fit() {
  const flow = useReactFlow()
  useEffect(() => {
    flow.setViewport({ x: 0, y: 0, zoom: 1 })
  }, [flow])
  return null
}

function useWidth() {
  const ref = useRef(null)
  const [width, setWidth] = useState(0)
  useLayoutEffect(() => {
    const el = ref.current
    if (!el) return undefined
    const measure = () => el.clientWidth && setWidth(el.clientWidth)
    measure()
    const observer = new ResizeObserver(measure)
    observer.observe(el)
    return () => observer.disconnect()
  }, [])
  return [ref, width]
}

// Where the run is, in one line.
function runLine(run, steps) {
  const tasks = steps.length
  const adapters = steps.filter((s) => s.adapters.length).length
  if (!run) return `${plural(tasks, 'step', 'steps')}, ${adapters} with an adapter, on one Granite Switch model`
  const done = steps.filter((s) => s.state?.status === 'completed').length
  const elapsed = (run.finished ?? Date.now()) - run.started
  const took = elapsed < 60_000 ? ms(elapsed) : span(elapsed)
  if (run.status === 'running') {
    if (run.waiting) return 'Waiting for the model to start'
    return `Step ${Math.min(done + 1, tasks)} of ${tasks}, ${took}`
  }
  const calls = usageOf(run).adapter
  if (run.status === 'done') return `${plural(done, 'step', 'steps')} in ${took}, ${plural(calls, 'adapter call', 'adapter calls')}`
  return `${done} of ${tasks} steps ran`
}

export default function TriagePlaybook({ alert, run, steps, onPick, onDetails }) {
  const plan = steps.map((s) => s.id)
  const [ref, width] = useWidth()
  const lay = useMemo(() => pipelineOf(plan, width), [plan.join(), width]) // eslint-disable-line react-hooks/exhaustive-deps
  const running = run?.status === 'running'
  useTicking(running)

  const state = !run ? null : running ? 'running' : run.status === 'done' ? 'done' : run.status === 'stopped' ? 'stopped' : 'error'
  const views = Object.fromEntries(steps.map((s) => [s.id, stepView(s, run, alert.kind)]))

  const nodes = lay.nodes.map((n) => {
    const step = steps.find((s) => s.id === n.id)
    const view = views[n.id]
    const called = calledAdapters(step)
    // Factuality Correction runs only when Detection flags the note.
    const planned = n.id === 'note_facts' ? step.adapters.slice(0, 1) : step.adapters
    const by = (called.length ? called : planned).map(adapterName).join(' + ') || 'Base model, no adapter'
    const found =
      view.status === 'running' ? 'Running' : view.status === 'waiting' ? (run ? 'Waiting' : 'Not run') : (view.note ?? view.flag)
    const about = [step.title, found, view.time != null ? `${by}, ${ms(view.time)}` : by].filter(Boolean).join('. ')
    return {
      id: n.id,
      type: 'step',
      position: { x: n.x, y: n.y },
      width: lay.node,
      height: FLOW.nodeH,
      data: {
        label: STEP_LABEL[n.id] ?? step.title,
        status: view.status,
        about,
        onPick: run && step.state ? onPick : undefined,
      },
    }
  })
  const edges = lay.edges.map(({ from, to, across }) => {
    const target = views[to]?.status
    const tone = target === 'running' ? 'live' : !target || target === 'waiting' || target === 'skipped' ? 'idle' : 'done'
    return {
      id: `${from}-${to}`,
      source: from,
      target: to,
      sourceHandle: across ? 'b' : 'r',
      targetHandle: across ? 't' : 'l',
      type: 'smoothstep',
      pathOptions: { offset: 8, borderRadius: 8 },
      animated: tone === 'live',
      className: `soc-flow-edge soc-flow-edge--${tone}`,
      ariaLabel: `${STEP_LABEL[from] ?? from}, then ${STEP_LABEL[to] ?? to}`,
      markerEnd: { type: MarkerType.ArrowClosed, width: 12, height: 12, color: EDGE_COLOR[tone] },
    }
  })

  return (
    <section className="soc-flow" aria-labelledby="soc-flow-title">
      <header className="soc-flow__head">
        <h2 className="soc-flow__title" id="soc-flow-title">
          Triage playbook
        </h2>
        {state && (
          <Tag type={RUN_TAG[state][0]} size="sm" className="soc-flow__state">
            {RUN_TAG[state][1]}
          </Tag>
        )}
        <span className="soc-flow__line">{runLine(run, steps)}</span>
        {/* The time ticks while it runs, so only the run's state is announced. */}
        <span className="cds--visually-hidden" aria-live="polite">
          {state ? `Triage ${RUN_TAG[state][1].toLowerCase()}` : ''}
        </span>
        {run && !running && (
          <button type="button" className="ask-link soc-flow__details" aria-haspopup="dialog" onClick={onDetails}>
            Run details
            <ChevronRight size={16} aria-hidden="true" />
          </button>
        )}
      </header>
      <div
        ref={ref}
        className="soc-flow__canvas"
        style={{ height: lay.height + 14 }}
        role="group"
        aria-label={`The triage's steps, in order${run ? '. A step that ran opens in the run panel' : ''}`}
      >
        {width > 0 && (
          <ReactFlowProvider>
            <ReactFlow
              nodes={nodes}
              edges={edges}
              nodeTypes={NODE_TYPES}
              onNodeClick={NOTHING}
              defaultViewport={{ x: 0, y: 0, zoom: 1 }}
              nodesDraggable={false}
              nodesConnectable={false}
              nodesFocusable={false}
              edgesFocusable={false}
              elementsSelectable={false}
              panOnDrag={false}
              panOnScroll={false}
              zoomOnScroll={false}
              zoomOnPinch={false}
              zoomOnDoubleClick={false}
              preventScrolling={false}
              attributionPosition="bottom-right"
            >
              <Fit />
            </ReactFlow>
          </ReactFlowProvider>
        )}
      </div>
    </section>
  )
}
