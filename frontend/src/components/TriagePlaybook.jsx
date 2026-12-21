import { useEffect, useLayoutEffect, useMemo, useRef, useState } from 'react'
import {
  Handle,
  MarkerType,
  Position,
  ReactFlow,
  ReactFlowProvider,
  useReactFlow,
} from '@xyflow/react'
import '@xyflow/react/dist/base.css'
import { Tag } from '@carbon/react'
import { adapterName, clock, ms, plural, sentenceCase, span } from '../lib/format'
import { calledAdapters, stepView, usageOf } from '../lib/triage'
import { DIM, TASKS, lanesOf } from '../lib/lanes'
import { ICONS, useTicking } from './Trace'

// The triage as a SOAR product draws a playbook run, live: a lane per stage, each task a card
// saying what it checks, what it found, and which adapter answered in how long, with the link
// into the running one moving. The run's controls sit in its header. A task that ran opens in
// the run panel with what it was sent.

// The run's state, as the playbook's header says it.
const RUN_TAG = {
  none: ['gray', 'Not run'],
  running: ['blue', 'Running'],
  done: ['green', 'Completed'],
  stopped: ['warm-gray', 'Stopped'],
  error: ['red', 'Failed'],
}

function TaskNode({ id, data }) {
  const { task, result, tone, status, by, time, call, onPick, severity } = data
  const Status = ICONS[status] ?? ICONS.waiting
  const className = ['soc-pb-node', `soc-pb-node--${call}`, `soc-pb-node--${status}`, onPick && 'soc-pb-node--pick']
    .filter(Boolean)
    .join(' ')
  const body = (
    <>
      <span className="soc-pb-node__task">{task}</span>
      {severity ? (
        <span className={`soc-pb-node__severity soc-pb-node__severity--${severity}`}>
          {severity[0].toUpperCase() + severity.slice(1)}
        </span>
      ) : (
        <span className={`soc-pb-node__result${tone ? ` ask-tone--${tone}` : ''}`}>
          <Status size={16} className="soc-pb-node__status" aria-hidden="true" />
          <span className="soc-pb-node__words">{result}</span>
        </span>
      )}
      <span className="soc-pb-node__foot">
        <span className="soc-pb-node__by">{by}</span>
        {time && <span className="soc-pb-node__time">{time}</span>}
      </span>
    </>
  )
  const label = [task, result, by].filter(Boolean).join(', ')
  return (
    <>
      <Handle type="target" position={Position.Left} id="l" className="soc-pb-handle" />
      <Handle type="target" position={Position.Top} id="t" className="soc-pb-handle" />
      {onPick ? (
        <button type="button" className={className} title={label} aria-label={`${label}. Open it in the run panel`} onClick={() => onPick(id)}>
          {body}
        </button>
      ) : (
        <div className={className} title={label}>
          {body}
        </div>
      )}
      <Handle type="source" position={Position.Right} id="r" className="soc-pb-handle" />
      <Handle type="source" position={Position.Bottom} id="b" className="soc-pb-handle" />
    </>
  )
}

function LaneNode({ data }) {
  return (
    <div className="soc-pb-lane">
      <div className="soc-pb-lane__label" style={{ width: DIM.label }}>
        {data.title}
      </div>
    </div>
  )
}

const NODE_TYPES = { task: TaskNode, lane: LaneNode }

const EDGE_COLOR = { idle: '#6f6f6f', live: '#4589ff', done: '#8d8d8d' }

// The map at the width it's shown: at the page's text size while it fits, smaller below that.
function Fit({ zoom }) {
  const flow = useReactFlow()
  useEffect(() => {
    flow.setViewport({ x: 0, y: 0, zoom })
  }, [flow, zoom])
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

const NOTHING = () => {}
const MIN_ZOOM = 0.8

// The run in one line beside its state: where it is while it runs, what it took once done.
function runLine(run, steps, usage, elapsed) {
  const tasks = steps.length
  if (!run) return `${plural(tasks, 'task', 'tasks')} on one Granite Switch model, each with its own adapter or none`
  const done = steps.filter((s) => s.state?.status === 'completed').length
  const took = elapsed < 60_000 ? ms(elapsed) : span(elapsed)
  if (run.status === 'running') {
    if (run.waiting) return 'Waiting for the model to start'
    const now = steps.findIndex((s) => s.state?.status === 'running')
    return `Task ${Math.max(now, done) + 1} of ${tasks}, ${took}`
  }
  const calls = usage.adapter ? `, ${plural(usage.adapter, 'adapter call', 'adapter calls')}` : ''
  if (run.status === 'done') return `${plural(done, 'task', 'tasks')} in ${took}${calls}. Select one to see what it was sent.`
  return `${done} of ${tasks} tasks ran`
}

export default function TriagePlaybook({ alert, run, steps, onPick, controls, settings }) {
  const plan = steps.map((s) => s.id)
  const [ref, width] = useWidth()
  const lay = useMemo(() => lanesOf(plan, width), [plan.join(), width]) // eslint-disable-line react-hooks/exhaustive-deps
  // At the page's text size while it fits, smaller down to MIN_ZOOM; narrower than that, the
  // map keeps its size and scrolls sideways in its frame, as a page does.
  const zoom = width ? Math.max(MIN_ZOOM, Math.min(1, width / lay.width)) : 1
  const inner = Math.max(width, Math.ceil(lay.width * zoom))
  // The lanes run the canvas's whole width, however the map is zoomed.
  const bandWidth = Math.max(lay.width, inner / zoom)
  const running = run?.status === 'running'
  useTicking(running)

  const byId = Object.fromEntries(steps.map((s) => [s.id, s]))
  const views = Object.fromEntries(steps.map((s) => [s.id, stepView(s, run, alert.kind)]))
  const state = !run ? 'none' : running ? 'running' : run.status === 'done' ? 'done' : run.status === 'stopped' ? 'stopped' : 'error'
  const [tagType, tagText] = RUN_TAG[state]
  const elapsed = run?.started ? (run.finished ?? (running ? Date.now() : run.started)) - run.started : 0

  const nodes = [
    ...lay.lanes.map((lane, i) => ({
      id: `lane-${lane.id}`,
      type: 'lane',
      position: { x: 0, y: i * DIM.laneH },
      width: bandWidth,
      height: DIM.laneH,
      zIndex: -1,
      selectable: false,
      data: lane,
    })),
    ...lay.nodes.map((n) => {
      const base = { id: n.id, type: 'task', position: { x: n.x, y: n.y }, width: lay.node, height: DIM.nodeH }
      if (n.id === 'alert') {
        return {
          ...base,
          data: {
            call: 'alert',
            task: `Alert ${alert.id}`,
            severity: alert.severity,
            by: alert.source,
            time: clock(alert.time),
          },
        }
      }
      const step = byId[n.id]
      const view = views[n.id]
      const called = calledAdapters(step)
      // Factuality Correction runs only when Detection flags the note, so until then the task
      // is Detection's.
      const planned = n.id === 'note_facts' ? step.adapters.slice(0, 1) : step.adapters
      const names = (called.length ? called : planned).map(adapterName)
      const result =
        view.status === 'running'
          ? 'Running…'
          : view.status === 'waiting'
            ? run
              ? 'Waiting'
              : 'Not run'
            : (view.note ?? view.flag ?? '')
      const tone = ['pass', 'stop', 'warn'].includes(view.status) ? view.status : view.status === 'failed' ? 'stop' : null
      return {
        ...base,
        data: {
          call: names.length ? 'adapter' : 'base',
          task: TASKS[n.id] ?? step.title,
          result,
          tone,
          status: view.status,
          by: names.join(' + ') || 'Base model, no adapter',
          time: view.time != null ? ms(view.time) : null,
          onPick: run && step.state ? onPick : undefined,
        },
      }
    }),
  ]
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
      // Lanes sit close, so a link turns near its ends rather than doubling back.
      pathOptions: { offset: 8, borderRadius: 8 },
      animated: tone === 'live',
      className: `soc-pb-edge soc-pb-edge--${tone}`,
      ariaLabel: `${TASKS[from] ?? from}, then ${sentenceCase(TASKS[to] ?? to)}`,
      markerEnd: { type: MarkerType.ArrowClosed, width: 14, height: 14, color: EDGE_COLOR[tone] },
    }
  })

  return (
    <section className="soc-pb" aria-labelledby="soc-pb-title">
      <header className="soc-pb__head">
        <div className="soc-pb__name">
          <h2 className="soc-pb__title" id="soc-pb-title">
            Triage playbook
          </h2>
          {/* The time ticks while it runs, so only the run's state is announced. */}
          <span className="cds--visually-hidden" aria-live="polite">
            {run ? `Triage ${tagText.toLowerCase()}` : ''}
          </span>
          <div className="soc-pb__sub">
            {run && (
              <Tag type={tagType} size="sm" className="soc-pb__state">
                {tagText}
              </Tag>
            )}
            <span>{runLine(run, steps, usageOf(run), elapsed)}</span>
          </div>
        </div>
        <div className="soc-pb__controls">{controls}</div>
      </header>
      {settings}
      <div
        ref={ref}
        className="soc-pb__canvas"
        style={{ height: Math.round(lay.height * zoom) + 2 }}
        role="group"
        aria-label={`Triage playbook: ${lay.lanes.map((l) => l.title).join(', then ')}. ${run ? 'A task that ran opens in the run panel.' : ''}`}
      >
        <div className="soc-pb__surface" style={{ width: inner || '100%' }}>
          {width > 0 && (
            <ReactFlowProvider>
              <ReactFlow
                nodes={nodes}
                edges={edges}
                nodeTypes={NODE_TYPES}
                onNodeClick={NOTHING}
                defaultViewport={{ x: 0, y: 0, zoom }}
                minZoom={0.5}
                maxZoom={1.5}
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
                <Fit zoom={zoom} />
              </ReactFlow>
            </ReactFlowProvider>
          )}
        </div>
      </div>
    </section>
  )
}
