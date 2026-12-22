// The triage as a pipeline: its steps left to right in the order the server runs them
// (backend/app/triage.py), one link from each to the next. Every step is a call to the one
// model. Narrower than the row needs, the steps wrap onto the next row.

// Each step in a word or two, to fit under its status.
export const STEP_LABEL = {
  injection: 'Injection',
  observables: 'Observables',
  technique: 'Technique',
  phishing: 'Phishing',
  social: 'Social eng.',
  cvss: 'CVSS',
  cwe: 'Weakness',
  techniques: 'Techniques',
  sentences: 'Sentences',
  verdict: 'Verdict',
  action: 'Action',
  policy: 'Policy',
  note: 'Case note',
  note_check: 'Note rules',
  note_facts: 'Note facts',
}

export const FLOW = { node: 104, nodeMin: 88, nodeMax: 140, nodeH: 60, gap: 24, rowGap: 24, pad: 12 }

// { nodes: [{ id, row, col, x, y }], edges: [{ from, to, across }], node, width, height } for
// a pipeline's steps, given the width it's shown at: as many to a row as fit at nodeMin, the
// rows balanced, each step widened to fill the row up to nodeMax.
export function pipelineOf(plan, fit = 0) {
  const { nodeMin, nodeMax, nodeH, gap, rowGap, pad } = FLOW
  const n = Math.max(plan.length, 1)
  const room = fit ? fit - 2 * pad : Infinity
  const fits = Math.max(1, Math.floor((room + gap) / (nodeMin + gap)))
  const rows = Math.ceil(n / Math.min(n, fits))
  const cols = Math.ceil(n / rows)
  const node = fit ? Math.floor(Math.max(nodeMin, Math.min(nodeMax, (room - (cols - 1) * gap) / cols))) : FLOW.node
  const nodes = plan.map((id, i) => {
    const row = Math.floor(i / cols)
    const col = i % cols
    return { id, row, col, x: pad + col * (node + gap), y: pad + row * (nodeH + rowGap) }
  })
  const edges = nodes.slice(1).map((s, i) => ({ from: nodes[i].id, to: s.id, across: nodes[i].row !== s.row }))
  return {
    nodes,
    edges,
    node,
    width: 2 * pad + cols * node + (cols - 1) * gap,
    height: 2 * pad + rows * nodeH + (rows - 1) * rowGap,
  }
}
