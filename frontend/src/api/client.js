// The page's calls, all to this app's own server (backend/app/main.py), which holds the
// endpoint's token. A question streams back as JSON lines, one per step as it runs, then the
// result, so the page can show each call as it happens.

async function getJson(path) {
  const res = await fetch(path)
  const data = await res.json().catch(() => ({}))
  if (!res.ok) throw Object.assign(new Error(data.detail || `Request failed (${res.status})`), { status: res.status })
  return data
}

export const getConfig = () => getJson('/api/config')

export function listPlaybooks({ q = '', agent = '', confidence = '' } = {}) {
  const params = new URLSearchParams()
  if (q.trim()) params.set('q', q.trim())
  if (agent) params.set('agent', agent)
  if (confidence) params.set('confidence', confidence)
  const query = params.toString()
  return getJson(`/api/playbooks${query ? `?${query}` : ''}`)
}

export const getPlaybook = (id) =>
  getJson(`/api/playbooks/${id.split('/').map(encodeURIComponent).join('/')}`)

// One question through the workflow, every check on. onEvent gets each line parsed.
export function ask({ question, history, signal, onEvent }) {
  return patiently('/api/ask', { question, history }, signal, onEvent)
}

// The endpoint scales to zero when idle and answers 503 until its GPU is up again. The
// server marks that error `starting`. Rather than fail the question, the page sends it
// again until the endpoint answers, and says it's waiting with a `starting` event.
export const RETRY_EVERY_MS = 15_000
export const KEEP_TRYING_MS = 10 * 60_000
export const GAVE_UP =
  'The endpoint still answered 503 after 10 minutes. It may be paused or failing to start; ' +
  'try again later.'

export async function patiently(path, body, signal, onEvent, wait = RETRY_EVERY_MS) {
  const since = Date.now()
  for (let attempt = 1; ; attempt += 1) {
    // After a 503, a step's "running" means nothing yet, since the call may get the same
    // 503. A retry holds those until something finishes, so one that fails again doesn't
    // flash a step on the page every 15 seconds.
    let held = attempt > 1 ? [] : null
    let starting = false
    await stream(path, body, signal, (event) => {
      if (event.type === 'error' && event.starting) {
        starting = true
      } else if (held && event.status === 'running') {
        held.push(event)
      } else {
        held?.forEach(onEvent)
        held = null
        onEvent(event)
      }
    })
    if (!starting) {
      held?.forEach(onEvent)
      return
    }
    if (Date.now() - since >= KEEP_TRYING_MS) {
      onEvent({ type: 'error', message: GAVE_UP })
      return
    }
    onEvent({ type: 'starting', since, every: wait, until: since + KEEP_TRYING_MS })
    await pause(wait, signal)
  }
}

// A wait that Stop ends, rejecting with the abort's AbortError.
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
    // FastAPI sends a string for refusals and a list of field errors for a 422.
    const detail = Array.isArray(data.detail)
      ? data.detail.map((d) => String(d.msg).replace(/^Value error, /, '')).join(' ')
      : data.detail
    throw Object.assign(new Error(detail || `Request failed (${res.status})`), {
      status: res.status,
    })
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

// Questions to offer: after an answer ('next'), from the cited playbooks' other sections; after
// Answerability stops a question ('closer'), from the passages found. Each has passed
// Answerability. They're extras, so a failure gives none rather than an error.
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

// A sentence read aloud by the voice server, as raw 16-bit mono PCM at the rate it names. A
// refusal carries the server's state, 'paused' or 'starting', so the page can say what to do.
export async function speak({ text, signal }) {
  const res = await fetch('/api/speak', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ text }),
    signal,
  })
  if (!res.ok) {
    const data = await res.json().catch(() => ({}))
    const detail = typeof data.detail === 'string' ? data.detail : 'That can’t be read aloud.'
    throw Object.assign(new Error(detail || `The voice failed (${res.status}).`), {
      status: res.status,
      state: data.state || '',
    })
  }
  return { pcm: await res.arrayBuffer(), sampleRate: Number(res.headers.get('X-Sample-Rate')) || 24000 }
}
