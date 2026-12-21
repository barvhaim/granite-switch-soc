// What an analyst does with an answer, read from the playbook it cites: the steps to
// investigate and respond, the mistakes to avoid, and its queries and rules. All of it is the
// playbook's own text, so nothing here is written by the model.

const CARD = '[0-9a-f]{16}(?:-[a-z]+)?'
const CARDS = new RegExp(`[ \\t]*\\[${CARD}(?:\\s*[,;]\\s*${CARD})*\\]`, 'g')
const LINK = /\[([^\]]+)\]\([^)\s]+\)/g
const FENCE = /^\s*(```|~~~)/
const TOP = /^ ?(?:(\d+)[.)]|[-*+])\s+(.*)$/
const NESTED = /^\s{2,}(?:\d+[.)]|[-*+])\s+(.*)$/
const PHASE = /^#{3,}\s+(?:\d+[.)]\s*)?(.*)$/

// The fences an analyst runs or deploys. Code samples in other languages (payloads, configs)
// stay in the passage, where the side panel shows them.
const QUERY_LANGS = new Set([
  'kql', 'sigma', 'yara', 'suricata', 'snort', 'spl', 'splunk', 'sql', 'eql', 'esql',
  'lucene', 'osquery', 'zeek', 'query', 'heuristic',
])
const QUERY_FENCE = /^([ \t]*)```([\w+-]*)[^\n]*\n([\s\S]*?)^[ \t]*```/gm

export function queriesIn(doc) {
  const found = []
  for (const [, indent, lang, body] of (doc.raw ?? '').matchAll(QUERY_FENCE)) {
    if (!QUERY_LANGS.has(lang.toLowerCase())) continue
    const text = body
      .split('\n')
      .map((line) => (line.startsWith(indent) ? line.slice(indent.length) : line))
      .join('\n')
      .replace(/\n+$/, '')
    if (text.trim()) found.push({ lang: lang.toLowerCase(), text })
  }
  return found
}

// A line as the page shows it: no card ids, which the playbook page numbers as sources, and
// a link's text without its address.
export const clean = (text) => text.replace(CARDS, '').replace(LINK, '$1').trim()

// A playbook's ## sections, in order, each with its Markdown. A heading inside a fence is
// code, not a section.
export function sectionsOf(body = '') {
  const out = []
  let current = null
  let fenced = false
  for (const line of body.split('\n')) {
    if (FENCE.test(line)) fenced = !fenced
    const head = !fenced && /^##\s+(.+?)\s*$/.exec(line)
    if (head) {
      current = { title: head[1], lines: [] }
      out.push(current)
    } else if (current) {
      current.lines.push(line)
    }
  }
  return out.map((s) => ({ title: s.title, body: s.lines.join('\n') }))
}

// A section's list as groups of items. A ### heading starts a group of its own, as a phase
// of the investigation. An item is a top-level list entry: the lines that continue it join
// it, and its nested entries are its points. A group is ordered when the playbook numbers
// every item in it. Fenced code is left to the queries.
export function listOf(body) {
  const groups = [{ title: null, items: [] }]
  let item = null
  let fenced = false
  for (const line of body.split('\n')) {
    if (FENCE.test(line)) {
      fenced = !fenced
      continue
    }
    if (fenced || !line.trim()) continue
    const phase = PHASE.exec(line)
    if (phase) {
      groups.push({ title: clean(phase[1]).replace(/\*\*/g, ''), items: [] })
      item = null
      continue
    }
    const top = TOP.exec(line)
    if (top) {
      item = { text: clean(top[2]), points: [], numbered: Boolean(top[1]) }
      groups.at(-1).items.push(item)
      continue
    }
    const nested = NESTED.exec(line)
    if (nested && item) {
      item.points.push(clean(nested[1]))
    } else if (item && /^\s/.test(line)) {
      if (item.points.length) item.points[item.points.length - 1] += ` ${clean(line)}`
      else item.text += ` ${clean(line)}`
    }
  }
  return groups
    .filter((g) => g.items.length)
    .map((g) => ({ ...g, ordered: g.items.every((i) => i.numbered) }))
}

// What a group of steps is called: plain "Investigate" for the usual section, and the
// section's own title otherwise, less its first word ("Path A: a suspected dump on a host").
function stepsTitle(title) {
  if (/^Investigation paths?\s*(?:\(ordered\))?$/i.test(title) || /^Investigation \/ /i.test(title)) {
    return 'Investigate'
  }
  const rest = clean(title.replace(/^Investigation\s+/i, ''))
  return rest[0].toUpperCase() + rest.slice(1)
}

// The steps, pitfalls and queries a playbook holds. Steps come from its Investigation path
// sections, numbered as the playbook numbers them, then its Response checks; each group is
// named by its phase, or by what the section's title adds to "Investigation path".
export function workOf(body) {
  const steps = []
  const pitfalls = []
  const queries = []
  for (const section of sectionsOf(body)) {
    if (/^Investigation\b/i.test(section.title)) {
      for (const group of listOf(section.body)) {
        steps.push({
          title: group.title ?? stepsTitle(section.title),
          phase: Boolean(group.title),
          ordered: group.ordered,
          items: group.items,
        })
      }
    } else if (/^Response checks?$/i.test(section.title)) {
      for (const group of listOf(section.body)) {
        steps.push({ title: group.title ?? 'Respond', phase: Boolean(group.title), ordered: group.ordered, items: group.items })
      }
    } else if (/^Pitfalls$/i.test(section.title)) {
      pitfalls.push(...listOf(section.body).flatMap((g) => g.items))
    }
    if (section.title !== 'Sources') {
      queries.push(...queriesIn({ raw: section.body }).map((q) => ({ ...q, section: section.title })))
    }
  }
  return { steps, pitfalls, queries }
}

// A step as one line and the rest: its bold lead if it opens with one, else its first
// sentence, so a list of steps reads as what to do, with the how a click away.
export function leadOf(text) {
  const bold = /^\*\*(.+?)\*\*[\s:.]*(.*)$/.exec(text)
  if (bold) return { lead: bold[1].replace(/[\s.:]+$/, ''), rest: bold[2] }
  const sentence = /^(.{20,160}?[.!?])\s+(\S.*)$/.exec(text)
  if (sentence) return { lead: sentence[1].replace(/\.$/, ''), rest: sentence[2] }
  return { lead: text.replace(/[\s.:]+$/, ''), rest: '' }
}

// The steps as an analyst works them: a playbook that splits its investigation into phases
// gives one step per phase, its items as the step's points; otherwise each item is a step,
// its nested entries the points. Investigation first, then the response checks.
export function nextSteps(work) {
  return work.steps.flatMap((group) =>
    group.phase
      ? [
          {
            lead: group.title.replace(/^Step\s+\d+\s*[:.)-]\s*/i, ''),
            rest: '',
            points: group.items.map((item) => item.text),
          },
        ]
      : group.items.map((item) => ({ ...leadOf(item.text), points: item.points })),
  )
}

// The playbooks an answer leans on, most cited first; with nothing cited, the ones the search
// found, in the order it ranked them. Each with the passages of it the answer had.
export function playbooksOf(documents = [], citations = []) {
  const cites = new Map()
  for (const c of citations ?? []) {
    const doc = documents.find((d) => String(d.id) === String(c.citation_doc_id))
    if (doc) cites.set(doc.playbook, (cites.get(doc.playbook) ?? 0) + 1)
  }
  const pool = cites.size ? documents.filter((d) => cites.has(d.playbook)) : documents
  const books = new Map()
  for (const doc of [...pool].sort((a, b) => a.n - b.n)) {
    const book = books.get(doc.playbook) ?? {
      id: doc.playbook,
      title: doc.title,
      confidence: doc.confidence,
      cites: cites.get(doc.playbook) ?? 0,
      first: doc.n,
      docs: [],
    }
    book.docs.push(doc)
    books.set(doc.playbook, book)
  }
  return [...books.values()].sort((a, b) => b.cites - a.cites || a.first - b.first)
}
