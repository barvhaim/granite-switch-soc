// The SOC pages' calls, to this app's own server (backend/app/main.py), which holds the
// endpoint's token. A triage and a deep analysis stream back as JSON lines, one per step as it
// runs, through the same patient retry the conversation uses while the endpoint wakes.
import { patiently } from './client'

function detailOf(data, status) {
  // FastAPI sends a string for refusals and a list of field errors for a 422.
  if (Array.isArray(data.detail)) {
    return data.detail.map((d) => String(d.msg).replace(/^Value error, /, '')).join(' ')
  }
  return data.detail || `Request failed (${status})`
}

async function getJson(path) {
  const res = await fetch(path)
  const data = await res.json().catch(() => ({}))
  if (!res.ok) throw Object.assign(new Error(detailOf(data, res.status)), { status: res.status })
  return data
}

export const getAdapters = () => getJson('/api/adapters')
export const listAlerts = () => getJson('/api/alerts')
export const getAlert = (id) => getJson(`/api/alerts/${encodeURIComponent(id)}`)

// One workbench tool: a single adapter (or a pair) on what the analyst pasted.
export async function runTool(name, body, signal) {
  const res = await fetch(`/api/tools/${name}`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
    signal,
  })
  const data = await res.json().catch(() => ({}))
  if (!res.ok) throw Object.assign(new Error(detailOf(data, res.status)), { status: res.status })
  return data
}

export const triage = ({ alert, checks, policy, signal, onEvent }) =>
  patiently('/api/triage', { alert, checks, policy }, signal, onEvent)

export const deepAttack = ({ commands, signal, onEvent }) =>
  patiently('/api/attack/deep', { commands }, signal, onEvent)

// The SOAR page: sample cases from each SOAR, a run of one, and the recent calls.
export const getSoarSamples = () => getJson('/api/soar/samples')
export const getSoarActivity = () => getJson('/api/soar/activity')
export async function trySoarSample(sample, signal) {
  const res = await fetch('/api/soar/try', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ sample }),
    signal,
  })
  const data = await res.json().catch(() => ({}))
  if (!res.ok) throw Object.assign(new Error(detailOf(data, res.status)), { status: res.status })
  return data
}
