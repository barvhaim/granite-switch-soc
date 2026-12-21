// The triage as a playbook in swimlanes, as SOAR products draw a run: one lane per stage, the
// tasks left to right in the order the server runs them (backend/app/triage.py), and one link
// from each task to the next, down into the next lane at its end. Every task but the alert
// itself is a call to the one model.

export const LANES = [
  { id: 'intake', title: 'Intake', steps: ['alert', 'injection'] },
  { id: 'enrich', title: 'Enrich', steps: ['technique', 'phishing', 'social', 'cvss', 'cwe', 'techniques', 'sentences'] },
  { id: 'decide', title: 'Decide', steps: ['verdict', 'action', 'policy'] },
  { id: 'report', title: 'Report', steps: ['note', 'note_check', 'note_facts'] },
]

// Each task as what it does, in a few words, to fit a card.
export const TASKS = {
  alert: 'The alert',
  injection: 'Screen for prompt injection',
  technique: 'Classify the ATT&CK technique',
  phishing: 'Check the phishing criterion',
  social: 'Spot social engineering',
  cvss: 'Score CVSS from the advisory',
  cwe: 'Name the weakness',
  techniques: 'Find techniques in the report',
  sentences: 'Mark the sentences that name one',
  verdict: 'Decide the verdict',
  action: 'Pick the next action',
  policy: 'Check it against SOC policy',
  note: 'Write the case note',
  note_check: 'Check the note’s rules',
  note_facts: 'Check the note’s facts',
}

export const DIM = { label: 96, node: 216, nodeMax: 300, nodeH: 84, gap: 40, laneH: 112, pad: 20 }

// { lanes, nodes: [{ id, lane, col, x, y }], edges: [{ from, to, across }], node, width, height }
// for a pipeline's steps; a lane with none of them is left out. Given the width it's shown at,
// the tasks widen to fill it, up to nodeMax, and narrower than DIM.node the map is zoomed out.
export function lanesOf(plan, fit = 0) {
  const present = new Set(['alert', ...plan])
  const lanes = LANES.map((l) => ({ ...l, steps: l.steps.filter((s) => present.has(s)) })).filter((l) => l.steps.length)
  const cols = Math.max(...lanes.map((l) => l.steps.length))
  const room = fit ? (fit - DIM.label - 2 * DIM.pad - (cols - 1) * DIM.gap) / cols : DIM.node
  const node = Math.floor(Math.max(DIM.node, Math.min(DIM.nodeMax, room)))
  const nodes = lanes.flatMap((lane, li) =>
    lane.steps.map((id, ci) => ({
      id,
      lane: li,
      col: ci,
      x: DIM.label + DIM.pad + ci * (node + DIM.gap),
      y: li * DIM.laneH + (DIM.laneH - DIM.nodeH) / 2,
    })),
  )
  const edges = nodes.slice(1).map((n, i) => ({ from: nodes[i].id, to: n.id, across: nodes[i].lane !== n.lane }))
  return {
    lanes,
    nodes,
    edges,
    node,
    width: DIM.label + 2 * DIM.pad + cols * node + (cols - 1) * DIM.gap,
    height: lanes.length * DIM.laneH,
  }
}
