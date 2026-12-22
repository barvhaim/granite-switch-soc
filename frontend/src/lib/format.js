// Small words and numbers the pages share.

// "ibm-granite/granite-switch-4.1-8b-preview" -> "Granite Switch 4.1 8B Preview".
export function modelLabel(repo) {
  const name = (repo ?? '').split('/').pop()
  if (!name) return 'Granite Switch'
  return name
    .split('-')
    .map((w) => (/^\d+(\.\d+)?b$/i.test(w) ? w.toUpperCase() : w[0].toUpperCase() + w.slice(1)))
    .join(' ')
}

export const modelCard = (repo) => `https://huggingface.co/${repo}`

export const ms = (v) => (v >= 1000 ? `${(v / 1000).toFixed(1)} s` : `${Math.round(v)} ms`)

export const plural = (n, one, many) => `${n.toLocaleString('en')} ${n === 1 ? one : many}`

// The specialists who wrote the playbooks, as a reader would name them.
export const AGENTS = {
  hunter: 'Threat hunting',
  threat: 'Threat intelligence',
  vuln: 'Vulnerability research',
  webapp: 'Web application',
  cloud: 'Cloud and identity',
  browser: 'Browser and extensions',
  custom: 'Your playbooks',
}

export const agentName = (agent) => AGENTS[agent] ?? agent

// A passage's section, and which part of it when the section was split into several, so two
// passages of one section can be told apart.
export const sectionName = (doc) =>
  doc.parts > 1 ? `${doc.section}, part ${doc.part} of ${doc.parts}` : doc.section

// A playbook's own rating of how well its claims are sourced.
export const CONFIDENCE_TAG = { high: 'green', medium: 'teal', low: 'warm-gray', unrated: 'gray' }

// The SOC pages' words: alert kinds, severities, verdicts, and links to ATT&CK and CWE.

export const pct = (p) => (typeof p === 'number' ? `${Math.round(p * 100)}%` : '–')
export function ago(iso, now = Date.now()) {
  const t = Date.parse(iso)
  if (Number.isNaN(t)) return ''
  const min = Math.round((now - t) / 60000)
  if (min < 1) return 'just now'
  if (min < 60) return `${min} min ago`
  const h = Math.round(min / 60)
  if (h < 24) return `${h} h ago`
  return new Date(t).toLocaleDateString(undefined, { month: 'short', day: 'numeric' })
}
export const clock = (iso) =>
  new Date(iso).toLocaleTimeString(undefined, { hour: '2-digit', minute: '2-digit', timeZone: 'UTC' }) + ' UTC'
export const KIND_LABEL = {
  endpoint: 'Endpoint',
  email: 'Email',
  chat: 'Conversation',
  vuln: 'Vulnerability',
  intel: 'Threat intel',
  network: 'Network',
  agent: 'AI agent',
}

export const SEVERITIES = ['critical', 'high', 'medium', 'low']

// Verdict keys as the triage returns them, worded for the queue.
export const VERDICT_LABEL = {
  malicious: 'Malicious',
  suspicious: 'Suspicious',
  benign: 'Benign',
}
export const INTEL_VERDICT_LABEL = {
  malicious: 'Relevant',
  suspicious: 'Partly relevant',
  benign: 'Not relevant',
}

export function verdictLabel(kind, key) {
  if (!key) return ''
  return (kind === 'intel' ? INTEL_VERDICT_LABEL : VERDICT_LABEL)[key] || key
}

export const token = (name) => `<|${name}|>`

export const attackUrl = (id) => {
  const [t, sub] = String(id).split('.')
  return `https://attack.mitre.org/techniques/${t}/${sub ? `${sub}/` : ''}`
}

export const tacticUrl = (id) => `https://attack.mitre.org/tactics/${id}/`

// A longer wait, as a person says it: "48 s", "2 min 10 s".
export const span = (v) => {
  const s = Math.round(v / 1000)
  if (s < 60) return `${s} s`
  return `${Math.floor(s / 60)} min${s % 60 ? ` ${s % 60} s` : ''}`
}

export const cweUrl = (id) => `https://cwe.mitre.org/data/definitions/${String(id).replace('CWE-', '')}.html`

// The entity fields worth a label, in the order an analyst scans them.
export const ENTITY_LABEL = {
  host: 'Host',
  user: 'User',
  process: 'Process',
  parent: 'Parent',
  mailbox: 'Mailbox',
  account: 'Account',
  external_contact: 'Contact',
  service: 'Service',
  feed: 'Feed',
  sector: 'Sector',
  agent: 'Agent',
  ticket: 'Ticket',
}

// Each adapter as the pages name it, the way the conversation names its own (Guardian Core,
// Query Rewrite). The control token is the id itself.
export const ADAPTER_NAMES = {
  tool_output_injection: 'Tool Output Injection',
  mitre_attack_short: 'MITRE ATT&CK Short',
  mitre_attack_classification: 'MITRE ATT&CK Classification',
  cvss_vector: 'CVSS Vector',
  cve_to_cwe: 'CVE to CWE',
  attack_techniques: 'ATT&CK Techniques',
  attack_link: 'ATT&CK Link',
  sent_gate: 'Sentence Gate',
  sent_link: 'Sentence Link',
  social_engineering_chat: 'Social Engineering Chat',
  ioc_extraction: 'IOC Extraction',
  'guardian-core': 'Guardian Core',
  'policy-guardrails': 'Policy Guardrails',
  'factuality-detection': 'Factuality Detection',
  'factuality-correction': 'Factuality Correction',
  'requirement-check': 'Requirement Check',
  'context-attribution': 'Context Attribution',
  decision: 'Decision',
  uncertainty: 'Uncertainty',
  query_rewrite: 'Query Rewrite',
  answerability: 'Answerability',
  query_clarification: 'Query Clarification',
  citations: 'Citations',
  hallucination_detection: 'Hallucination Detection',
}

export const adapterName = (id) =>
  ADAPTER_NAMES[id] ?? String(id).replace(/[-_]/g, ' ').replace(/\b\w/g, (c) => c.toUpperCase())

// A title in the middle of a sentence: "Encoded PowerShell…" reads "encoded PowerShell…", and
// "LSASS memory dump…" or "AI agent" stay as they are.
export const sentenceCase = (title) => (/^[A-Z][a-z]/.test(title) ? title[0].toLowerCase() + title.slice(1) : title)
