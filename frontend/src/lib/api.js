// The page's calls, all to this app's own server (backend/app/main.py), which holds the
// endpoint's token. A triage, a deep analysis and a question stream back as JSON lines, one
// per step as it runs, so the page shows each adapter call as it happens.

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

export const getConfig = () => getJson('/api/config')
export const getAdapters = () => getJson('/api/adapters')
export const listAlerts = () => getJson('/api/alerts')
export const getAlert = (id) => getJson(`/api/alerts/${encodeURIComponent(id)}`)
export const listPlaybooks = (q = '') =>
  getJson(`/api/playbooks${q.trim() ? `?q=${encodeURIComponent(q.trim())}` : ''}`)
export const getPlaybook = (id) =>
  getJson(`/api/playbooks/${id.split('/').map(encodeURIComponent).join('/')}`)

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

export const ask = ({ question, history, adapters, signal, onEvent }) =>
  patiently('/api/ask', { question, history, adapters }, signal, onEvent)

export async function followups({ question, kind = 'next', answer = '', passages, signal }) {
  const res = await fetch('/api/followups', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ question, kind, answer, passages }),
    signal,
  })
  if (!res.ok) return { questions: [] }
  return res.json()
}

// The endpoint scales to zero when idle and answers 503 until its GPU is up again. The
// server marks that error `starting`; rather than fail, the page sends the request again
// until the endpoint answers, and says it's waiting with a `starting` event.
export const RETRY_EVERY_MS = 15_000
export const KEEP_TRYING_MS = 10 * 60_000
export const GAVE_UP =
  'The endpoint still answered 503 after 10 minutes. It may be paused or failing to start; ' +
  'try again later.'

export async function patiently(path, body, signal, onEvent, wait = RETRY_EVERY_MS) {
  const since = Date.now()
  for (;;) {
    let starting = false
    await stream(path, body, signal, (event) => {
      if (event.type === 'error' && event.starting) starting = true
      else onEvent(event)
    })
    if (!starting) return
    if (Date.now() - since >= KEEP_TRYING_MS) {
      onEvent({ type: 'error', message: GAVE_UP })
      return
    }
    onEvent({ type: 'starting', since, every: wait })
    await pause(wait, signal)
  }
}

function pause(ms, signal) {
  return new Promise((resolve, reject) => {
    const aborted = () => signal.reason ?? new DOMException('Aborted', 'AbortError')
    if (signal?.aborted) return reject(aborted())
    const stop = () => {
      clearTimeout(timer)
      reject(aborted())
    }
    const timer = setTimeout(() => {
      signal?.removeEventListener('abort', stop)
      resolve()
    }, ms)
    signal?.addEventListener('abort', stop, { once: true })
  })
}

export async function stream(path, body, signal, onEvent) {
  const res = await fetch(path, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
    signal,
  })
  if (!res.ok) {
    const data = await res.json().catch(() => ({}))
    throw Object.assign(new Error(detailOf(data, res.status)), { status: res.status })
  }
  const reader = res.body.getReader()
  const decoder = new TextDecoder()
  let buffer = ''
  const flush = (final) => {
    let end
    while ((end = buffer.indexOf('\n')) >= 0) {
      const line = buffer.slice(0, end).trim()
      buffer = buffer.slice(end + 1)
      if (line) onEvent(JSON.parse(line))
    }
    if (final && buffer.trim()) onEvent(JSON.parse(buffer))
  }
  for (;;) {
    const { value, done } = await reader.read()
    if (done) break
    buffer += decoder.decode(value, { stream: true })
    flush(false)
  }
  flush(true)
}
