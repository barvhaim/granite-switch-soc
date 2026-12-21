import { useEffect, useLayoutEffect, useMemo, useRef, useState } from 'react'
import {
  Background,
  BackgroundVariant,
  Controls,
  Handle,
  MarkerType,
  Position,
  ReactFlow,
  ReactFlowProvider,
  useReactFlow,
} from '@xyflow/react'
import '@xyflow/react/dist/base.css'
import { Button, Tag } from '@carbon/react'
import {
  Analytics,
  Book,
  Bot,
  Catalog,
  Chat,
  Debug,
  DecisionTree,
  DocumentTasks,
  Email,
  Flow,
  Laptop,
  ListChecked,
  Pen,
  Policy,
  Rule,
  Security,
  Terminal,
  TextLink,
} from '@carbon/icons-react'
import { KIND_LABEL, adapterName, clock, ms, plural, sentenceCase, span } from '../lib/format'
import { calledAdapters, stepView, usageOf } from '../lib/triage'
import { DIM, TASKS, lanesOf } from '../lib/lanes'
import { ICONS, useTicking } from './Trace'

// The triage as a SOAR product draws a playbook run, live: a lane per stage, each task a node
// with the adapter it switches on, what it decided and how long it took, and the link into the
// running one moving. A task that ran opens in the run panel with what it was sent.

const STEP_ICONS = {
  injection: Security,
  technique: Terminal,
  phishing: Rule,
  social: Chat,
  cvss: Analytics,
  cwe: Debug,
  techniques: Catalog,
  sentences: TextLink,
  verdict: DecisionTree,
  action: Flow,
  policy: Policy,
  note: Pen,
  note_check: ListChecked,
  note_facts: DocumentTasks,
}
const KIND_ICONS = { endpoint: Laptop, email: Email, chat: Chat, vuln: Debug, intel: Book, agent: Bot }

// The run's state, as the playbook's header says it.
const RUN_TAG = {
  none: ['gray', 'Not run'],
  running: ['blue', 'Running'],
  done: ['green', 'Completed'],
  stopped: ['warm-gray', 'Stopped'],
  error: ['red', 'Failed'],
}

function TaskNode({ id, data }) {
  const { icon: Icon, title, task, result, tone, status, time, call, onPick, severity } = data
  const Status = ICONS[status] ?? ICONS.waiting
  const className = [
    'soc-pb-node',
    `soc-pb-node--${call}`,
    `soc-pb-node--${status}`,
    onPick && 'soc-pb-node--pick',
  ]
    .filter(Boolean)
    .join(' ')
  const body = (
    <>
      <span className="soc-pb-node__head">
        <span className="soc-pb-node__icon" aria-hidden="true">
          <Icon size={16} />
        </span>
        <span className="soc-pb-node__title">{title}</span>
      </span>
      <span className="soc-pb-node__task">{task}</span>
      <span className="soc-pb-node__foot">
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
        {time && <span className="soc-pb-node__time">{time}</span>}
      </span>
    </>
  )
  const label = [title, task, result].filter(Boolean).join(', ')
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
        <span className="soc-pb-lane__title">{data.title}</span>
        <span className="soc-pb-lane__lede">{data.lede}</span>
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
const CONTROLS = 56
const MIN_ZOOM = 0.8

export default function TriagePlaybook({ alert, run, steps, onPick, onDetails }) {
  const plan = steps.map((s) => s.id)
  const [ref, width] = useWidth()
  // The zoom buttons keep a strip down the right to themselves.
  const room = Math.max(0, width - CONTROLS)
  const lay = useMemo(() => lanesOf(plan, room), [plan.join(), room]) // eslint-disable-line react-hooks/exhaustive-deps
  // Smaller than the page's text down to MIN_ZOOM; narrower than that, the map keeps its size
  // and scrolls sideways in its frame, as a page does, rather than shrinking past reading.
  const zoom = width ? Math.max(MIN_ZOOM, Math.min(1, room / lay.width)) : 1
  const inner = Math.max(width, Math.ceil(lay.width * zoom) + CONTROLS)
  // The lanes run the canvas's whole width, however the map is zoomed.
  const bandWidth = Math.max(lay.width, inner / zoom)
  // A mouse drags the map; a finger scrolls the page, and the frame, as it would anywhere.
  const fine = useMemo(() => window.matchMedia?.('(pointer: fine)').matches ?? true, [])
  const running = run?.status === 'running'
  useTicking(running)

  const byId = Object.fromEntries(steps.map((s) => [s.id, s]))
  const views = Object.fromEntries(steps.map((s) => [s.id, stepView(s, run, alert.kind)]))
  const done = steps.filter((s) => s.state?.status === 'completed').length
  const now = steps.findIndex((s) => s.state?.status === 'running')
  const state = !run ? 'none' : running ? 'running' : run.status === 'done' ? 'done' : run.status === 'stopped' ? 'stopped' : 'error'
  const [tagType, tagText] = RUN_TAG[state]
  const elapsed = run?.started ? (run.finished ?? (running ? Date.now() : run.started)) - run.started : 0
  const usage = usageOf(run)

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
            icon: KIND_ICONS[alert.kind] ?? Laptop,
            title: alert.id,
            task: `${KIND_LABEL[alert.kind]} from ${alert.source}`,
            severity: alert.severity,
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
      const ran = Boolean(step.state)
      const result =
        view.status === 'running'
          ? 'Running…'
          : view.status === 'waiting'
            ? run
              ? 'Waiting'
              : names.length
                ? 'Adapter call'
                : 'Base model call'
            : (view.note ?? view.flag ?? '')
      const tone = ['pass', 'stop', 'warn'].includes(view.status) ? view.status : view.status === 'failed' ? 'stop' : null
      return {
        ...base,
        data: {
          call: names.length ? 'adapter' : 'base',
          icon: STEP_ICONS[n.id] ?? Flow,
          title: names.join(' + ') || 'Base model',
          task: TASKS[n.id] ?? step.title,
          result,
          tone,
          status: view.status,
          time: view.time != null ? ms(view.time) : null,
          onPick: run && ran ? onPick : undefined,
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
  const tasks = steps.length

  return (
    <section className="soc-pb" aria-labelledby="soc-pb-title">
      <header className="soc-pb__head">
        <div className="soc-pb__name">
          <h2 className="soc-pb__title" id="soc-pb-title">
            Triage playbook
          </h2>
          <p className="soc-pb__sub">
            {KIND_LABEL[alert.kind]} alert, {plural(tasks, 'task', 'tasks')} on one Granite Switch model
          </p>
        </div>
        <dl className="soc-pb__facts">
          <div>
            <dt>Status</dt>
            <dd>
              <Tag type={tagType} size="sm">
                {tagText}
              </Tag>
            </dd>
          </div>
          <div>
            <dt>Progress</dt>
            <dd>
              {running && now >= 0 ? `Task ${now + 1} of ${tasks}` : `${done} of ${tasks} ran`}
            </dd>
          </div>
          <div>
            <dt>Adapter calls</dt>
            <dd>{usage.adapter || '–'}</dd>
          </div>
          <div>
            <dt>Elapsed</dt>
            <dd className="soc-pb__mono">{elapsed ? (elapsed < 60_000 ? ms(elapsed) : span(elapsed)) : '–'}</dd>
          </div>
        </dl>
        {run && (
          <Button kind="ghost" size="sm" onClick={onDetails}>
            Run details
          </Button>
        )}
      </header>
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
              panOnDrag={fine}
              panOnScroll={false}
              zoomOnScroll={false}
              zoomOnPinch
              zoomOnDoubleClick={false}
              preventScrolling={false}
              attributionPosition="bottom-left"
            >
              <Fit zoom={zoom} />
              <Background variant={BackgroundVariant.Dots} gap={16} size={1} />
              <Controls showInteractive={false} position="bottom-right" fitViewOptions={{ maxZoom: 1, padding: 0.04 }} />
            </ReactFlow>
          </ReactFlowProvider>
        )}
        </div>
      </div>
      <footer className="soc-pb__legend">
        <span className="soc-pb__key soc-pb__key--adapter">Adapter call</span>
        <span className="soc-pb__key soc-pb__key--base">Base model, no adapter</span>
        <span className="soc-pb__key soc-pb__key--off">Switched off or not reached</span>
        <span className="soc-pb__hint">{run ? 'Select a task to see what it was sent and answered.' : 'Run the triage to light it up.'}</span>
      </footer>
    </section>
  )
}
