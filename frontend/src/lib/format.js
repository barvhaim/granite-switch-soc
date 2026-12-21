// Small formatting shared by the pages.

export const pct = (p) => (typeof p === 'number' ? `${Math.round(p * 100)}%` : '–')

export const ms = (n) => (typeof n !== 'number' ? '' : n < 1000 ? `${n} ms` : `${(n / 1000).toFixed(1)} s`)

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

export const cweUrl = (id) => `https://cwe.mitre.org/data/definitions/${String(id).replace('CWE-', '')}.html`

// The entity fields worth a label, in the order an analyst scans them.
export const ENTITY_LABEL = {
  host: 'Host',
  user: 'User',
  process: 'Process',
  parent: 'Parent',
  mailbox: 'Mailbox',
  external_contact: 'Contact',
  service: 'Service',
  feed: 'Feed',
  sector: 'Sector',
  agent: 'Agent',
  ticket: 'Ticket',
}
