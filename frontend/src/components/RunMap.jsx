import { useLayoutEffect, useMemo, useRef, useState } from 'react'
import { Handle, MarkerType, Position, ReactFlow } from '@xyflow/react'
import '@xyflow/react/dist/base.css'
import { modelLabel } from '../lib/format'

// A question's run as a map, from the hub's Try it (TryFlow.jsx): what goes in, each call to
// the model, and how they lead into each other. The calls sit inside one box, the model,
// because that's the claim the page makes: every check is the same model with a different
// adapter switched on, or none. What runs without a model, the search over the playbooks,
// sits outside it.
//
// A spec is { cols, steps, links, label, direction, caption }. A step is { id, col, row,
// title, note, time, state, inModel, span }, where row may be fractional to sit between two
// rows, and state is idle, running, done, error or off. A link is { from, to, side }: down by
// default.
//
// With direction 'row' the calls run left to right in the box, and a step outside the model
// sits in the lane under it (row 1), as wide as `span` columns: the link into it drops from
// the step above its left half, and the link out rises into the step above its right half.
//
// The map is laid out to its width at a zoom of 1, so its text is the page's size, and
// nothing pans, zooms or drags: it is read, not edited. Where the page passes onPick, a step
// that ran is a button that shows that step in the panel.

const PAD = 4
const GAP = 28
const MAX_W = 280
const FRAME_PAD = 12
const FRAME_HEAD = 28

const SIZES = {
  normal: { node: 58, gap: 28 },
  dense: { node: 46, gap: 18 },
}

// Tall enough for an adapter's name, its note on two lines, and its time under them.
const ROW = { node: 112, under: 72, lane: 36, gap: 16, minCol: 120 }

function layoutRow(spec, width) {
  const cols = spec.cols
  const edge = PAD + FRAME_PAD
  const colW = Math.max(ROW.minCol, Math.min(MAX_W, (width - 2 * edge - (cols - 1) * ROW.gap) / cols))
  const span = cols * colW + (cols - 1) * ROW.gap
  // Narrower than that, the map keeps its size and scrolls sideways in its frame.
  const total = Math.max(width, span + 2 * edge)
  const left = (total - span) / 2
  const x = (col) => left + col * (colW + ROW.gap)
  const top = PAD + FRAME_PAD
  const boxBottom = top + ROW.node + FRAME_PAD + FRAME_HEAD
  const underY = boxBottom + ROW.lane
  const under = spec.steps.some((s) => s.row === 1)
  const height = (under ? underY + ROW.under : boxBottom) + PAD

  const steps = spec.steps.map((s) => {
    const cells = s.span ?? 1
    const w = cells * colW + (cells - 1) * ROW.gap
    const data = { ...s }
    if (s.row === 1) {
      // Where the columns above it are centred, as a share of its width, so its links run
      // straight up and down.
      data.handleIn = `${((colW / 2) / w) * 100}%`
      data.handleOut = `${((w - colW / 2) / w) * 100}%`
    }
    return {
      id: s.id,
      type: 'step',
      position: { x: x(s.col ?? 0), y: s.row === 1 ? underY : top },
      width: w,
      height: s.row === 1 ? ROW.under : ROW.node,
      data,
    }
  })
  const boxed = steps.filter((s) => s.data.inModel)
  const nodes = [...steps]
  if (boxed.length) {
    const minX = Math.min(...boxed.map((s) => s.position.x)) - FRAME_PAD
    const maxX = Math.max(...boxed.map((s) => s.position.x + s.width)) + FRAME_PAD
    nodes.unshift({
      id: '__box',
      type: 'model',
      position: { x: minX, y: top - FRAME_PAD },
      width: maxX - minX,
      height: boxBottom - (top - FRAME_PAD),
      zIndex: -1,
      data: { label: spec.model },
    })
  }
  return { nodes, edges: edgesFor(spec), height, width: total }
}

export function layout(spec, width, density = 'normal') {
  if (spec.direction === 'row') return layoutRow(spec, width)
  const { node: NODE_H, gap: ROW_GAP } = SIZES[density]
  const cols = spec.cols ?? 1
  // Steps side by side with links between them, the agent's loop, need room
  // for two arrows between them.
  const sideways = (spec.links ?? []).some((l) => l.side && l.side !== 'down')
  const gap = sideways ? GAP * 2 : GAP
  // The box's padding is kept inside the width, so its sides aren't cut off.
  const edge = PAD + FRAME_PAD
  const colW = Math.min(MAX_W, (width - 2 * edge - (cols - 1) * gap) / cols)
  const left = (width - (cols * colW + (cols - 1) * gap)) / 2
  const x = (col) => left + col * (colW + gap)

  // Whole rows in order, with the box's padding where it starts and room for
  // its name where it ends; a fractional row sits between its neighbours.
  // The name sits at the bottom, where no link crosses into the box.
  const rows = [...new Set(spec.steps.map((s) => s.row).filter(Number.isInteger))].sort(
    (a, b) => a - b,
  )
  const inModel = (row) => spec.steps.some((s) => s.row === row && s.inModel)
  const rowY = {}
  let y = PAD
  let inside = false
  for (const row of rows) {
    const now = inModel(row)
    if (now && !inside) y += FRAME_PAD
    if (!now && inside) y += FRAME_PAD + FRAME_HEAD
    inside = now
    rowY[row] = y
    y += NODE_H + ROW_GAP
  }
  const height = y - ROW_GAP + PAD + (inside ? FRAME_PAD + FRAME_HEAD : 0)
  const yOf = (row) => {
    if (rowY[row] != null) return rowY[row]
    const below = rows.find((r) => r > row)
    const above = rows.findLast((r) => r < row)
    return (rowY[above] + rowY[below]) / 2
  }

  const steps = spec.steps.map((s) => ({
    id: s.id,
    type: 'step',
    position: { x: x(s.col ?? 0), y: yOf(s.row) },
    width: colW,
    height: NODE_H,
    data: s,
  }))
  const boxed = steps.filter((s) => s.data.inModel)
  const nodes = [...steps]
  if (boxed.length) {
    const minX = Math.min(...boxed.map((s) => s.position.x)) - FRAME_PAD
    const maxX = Math.max(...boxed.map((s) => s.position.x + colW)) + FRAME_PAD
    const minY = Math.min(...boxed.map((s) => s.position.y)) - FRAME_PAD
    const maxY = Math.max(...boxed.map((s) => s.position.y + NODE_H)) + FRAME_PAD + FRAME_HEAD
    nodes.unshift({
      // Named apart from the steps, one of which is the base model.
      id: '__box',
      type: 'model',
      position: { x: minX, y: minY },
      width: maxX - minX,
      height: maxY - minY,
      zIndex: -1,
      data: { label: spec.model },
    })
  }

  return { nodes, edges: edgesFor(spec), height, width }
}

// Each link's ends: down leaves a step's bottom for the next one's top; right runs side to
// side; below drops into the lane under the box, and above rises out of it.
const HANDLES = {
  down: ['b', 't'],
  right: ['sr', 'tl'],
  left: ['sl', 'tr'],
  below: ['b', 'ti'],
  above: ['so', 'tb'],
}

function edgesFor(spec) {
  const state = Object.fromEntries(spec.steps.map((s) => [s.id, s.state ?? 'idle']))
  return (spec.links ?? []).map(({ from, to, side = 'down' }) => {
    const [sourceHandle, targetHandle] = HANDLES[side]
    // A link is as far along as the step it leads to.
    const reached = state[to]
    const tone =
      reached === 'running' ? 'live' : reached === 'idle' || reached === 'off' ? 'idle' : 'done'
    return {
      id: `${from}-${to}`,
      source: from,
      target: to,
      sourceHandle,
      targetHandle,
      type: 'smoothstep',
      // Rows sit close, so a link turns near its ends rather than doubling back.
      pathOptions: { offset: 8, borderRadius: 6 },
      animated: tone === 'live',
      className: `try-flow__link try-flow__link--${tone}`,
      // In stroke widths: 9 at 1.5 is 13.5 px, short of the dense rows' gap.
      markerEnd: { type: MarkerType.ArrowClosed, width: 9, height: 9, color: MARKER[tone] },
    }
  })
}

// The links' colours, as index.scss strokes them. A marker is found by an id made of its
// colour, which a CSS variable's spaces and brackets break.
const MARKER = {
  idle: '#a8a8a8',
  live: '#0f62fe',
  done: '#525252',
}

const side = (top) => ({ top, opacity: 0 })

function StepNode({ id, data }) {
  const { title, note, time, state = 'idle', inModel, onPick, picked, handleIn, handleOut } = data
  const className = [
    'try-flow__step',
    `try-flow__step--${state}`,
    inModel && 'try-flow__step--call',
    onPick && 'try-flow__step--pick',
    data.span > 1 && 'try-flow__step--wide',
    picked && 'try-flow__step--picked',
  ]
    .filter(Boolean)
    .join(' ')
  const body = (
    <>
      <span className="try-flow__title">{title}</span>
      {/* The time on the note's line, so a long capability name keeps its room. */}
      <span className="try-flow__foot">
        {note && <span className="try-flow__note">{note}</span>}
        {time && <span className="try-flow__time">{time}</span>}
      </span>
    </>
  )
  const tip = [title, note].filter(Boolean).join(': ')
  // The handles sit beside the step, not in it: a button holds no blocks.
  return (
    <>
      <Handle type="target" position={Position.Top} id="t" style={{ opacity: 0 }} />
      <Handle type="target" position={Position.Left} id="tl" style={side('35%')} />
      <Handle type="target" position={Position.Right} id="tr" style={side('65%')} />
      <Handle type="target" position={Position.Bottom} id="tb" style={{ opacity: 0 }} />
      {handleIn && (
        <Handle type="target" position={Position.Top} id="ti" style={{ left: handleIn, opacity: 0 }} />
      )}
      {handleOut && (
        <Handle type="source" position={Position.Top} id="so" style={{ left: handleOut, opacity: 0 }} />
      )}
      {onPick ? (
        <button
          type="button"
          className={className}
          title={tip}
          aria-pressed={Boolean(picked)}
          onClick={() => onPick(id)}
        >
          {body}
        </button>
      ) : (
        <div className={className} title={tip}>
          {body}
        </div>
      )}
      <Handle type="source" position={Position.Bottom} id="b" style={{ opacity: 0 }} />
      <Handle type="source" position={Position.Right} id="sr" style={side('35%')} />
      <Handle type="source" position={Position.Left} id="sl" style={side('65%')} />
    </>
  )
}

function ModelNode({ data }) {
  return (
    <div className="try-flow__model">
      <span className="try-flow__model-name">{data.label}</span>
    </div>
  )
}

const NODE_TYPES = { step: StepNode, model: ModelNode }

// Its own width, measured, so the map is laid out at the size it's shown.
function useWidth(fallback) {
  const ref = useRef(null)
  const [width, setWidth] = useState(fallback)
  useLayoutEffect(() => {
    const el = ref.current
    if (!el) return undefined
    const measure = () => {
      if (el.clientWidth) setWidth(el.clientWidth)
    }
    measure()
    const observer = new ResizeObserver(measure)
    observer.observe(el)
    return () => observer.disconnect()
  }, [])
  return [ref, width]
}

// React Flow lets a node take the pointer only when the map has a click
// handler. The step's own button does the work, so the map's does nothing.
const NOTHING = () => {}

// onPick(id) is called for a step in `pickable`, the ids of the steps whose
// calls the panel can show; `picked` is the step of the call it shows.
export default function RunMap({
  spec,
  modelRepo,
  density = 'normal',
  onPick,
  pickable = [],
  picked = null,
}) {
  const [ref, width] = useWidth(480)
  const full = { ...spec, model: modelLabel(modelRepo) || 'Granite Switch' }
  const { nodes: laid, edges, height, width: drawn } = useMemo(
    () => layout(full, width, density),
    // The spec is rebuilt each render; its text is what changes the map.
    [JSON.stringify(full), width, density],
  )
  const canPick = Boolean(onPick) && pickable.length > 0
  const nodes = canPick
    ? laid.map((n) =>
        n.type === 'step' && pickable.includes(n.id)
          ? { ...n, data: { ...n.data, onPick, picked: n.id === picked } }
          : n,
      )
    : laid
  const row = spec.direction === 'row'
  return (
    <figure className={row ? 'try-flow try-flow--row' : 'try-flow'}>
      <div ref={ref} className="try-flow__frame">
      <div
        className="try-flow__canvas"
        // Room under the last step for React Flow's credit.
        style={{ height: height + 16, width: row ? drawn : undefined }}
        // A picture until a step can be picked, then a group of its buttons.
        role={canPick ? 'group' : 'img'}
        aria-label={spec.label}
      >
        <ReactFlow
          nodes={nodes}
          edges={edges}
          onNodeClick={canPick ? NOTHING : undefined}
          nodeTypes={NODE_TYPES}
          defaultViewport={{ x: 0, y: 0, zoom: 1 }}
          minZoom={1}
          maxZoom={1}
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
          proOptions={{ hideAttribution: true }}
          aria-hidden={canPick ? undefined : 'true'}
        />
      </div>
      </div>
      <figcaption className="try-flow__caption">
        {spec.caption ?? 'The box is one model. Each call in it switches an adapter on, or none.'}
        {canPick ? ' Pick a step to see it.' : ''}
      </figcaption>
    </figure>
  )
}
