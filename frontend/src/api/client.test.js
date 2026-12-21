import { afterEach, beforeEach, expect, it, vi } from 'vitest'
import { GAVE_UP, KEEP_TRYING_MS, RETRY_EVERY_MS, ask, getPlaybook, stream } from './client'

// While the endpoint starts it answers 503, which the server streams as an error marked
// `starting` (backend/app/workflow.py ndjson). Each fetch here answers with the next
// script's JSON lines.
function serve(...scripts) {
  const fetch = vi.fn(
    async () => new Response(scripts.shift().map((e) => `${JSON.stringify(e)}\n`).join('')),
  )
  vi.stubGlobal('fetch', fetch)
  return fetch
}

const RUNNING = { type: 'step', step: 'harm', status: 'running' }
const DONE = { type: 'step', step: 'harm', status: 'completed', output: 0.02 }
const RESULT = { type: 'result', state: 'done', reply: 'Hunt for device-code sign-ins.' }
const WAKING = { type: 'error', message: 'The endpoint is unavailable (503).', starting: true }
const COLD = [RUNNING, WAKING]

function asking(signal) {
  const events = []
  const done = ask({ question: 'q', history: [], signal, onEvent: (e) => events.push(e) })
  return { events, done }
}
const kinds = (events) => events.map((e) => (e.status ? `${e.type}:${e.status}` : e.type))

// The streams settle in microtasks, so only the waits between tries are faked.
beforeEach(() => vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout', 'Date'] }))
afterEach(() => {
  vi.useRealTimers()
  vi.unstubAllGlobals()
})

it('sends the question again while the endpoint starts, then streams the answer', async () => {
  const fetch = serve(COLD, COLD, [RUNNING, DONE, RESULT])
  const { events, done } = asking()
  await vi.runAllTimersAsync()
  await done
  expect(fetch).toHaveBeenCalledTimes(3)
  // The second try's step never finished, so it doesn't show; the third's does.
  expect(kinds(events)).toEqual([
    'step:running',
    'starting',
    'starting',
    'step:running',
    'step:completed',
    'result',
  ])
  const { since } = events[1]
  expect(events[1]).toEqual({ type: 'starting', since, every: RETRY_EVERY_MS, until: since + KEEP_TRYING_MS })
})

it('passes other errors through at once', async () => {
  const fetch = serve([RUNNING, { type: 'error', message: 'The workflow couldn’t finish.' }])
  const { events, done } = asking()
  await done
  expect(fetch).toHaveBeenCalledTimes(1)
  expect(events.at(-1)).toEqual({ type: 'error', message: 'The workflow couldn’t finish.' })
})

it('gives up when the endpoint still answers 503 after ten minutes', async () => {
  const fetch = serve(...Array.from({ length: 50 }, () => COLD))
  const { events, done } = asking()
  await vi.runAllTimersAsync()
  await done
  // A try every 15 seconds from 0 to 600 s.
  expect(fetch).toHaveBeenCalledTimes(KEEP_TRYING_MS / RETRY_EVERY_MS + 1)
  expect(events.at(-1)).toEqual({ type: 'error', message: GAVE_UP })
})

it('stops waiting when the visitor presses Stop', async () => {
  const fetch = serve(COLD, COLD)
  const controller = new AbortController()
  const { done } = asking(controller.signal)
  const settled = expect(done).rejects.toMatchObject({ name: 'AbortError' })
  await vi.advanceTimersByTimeAsync(1000)
  controller.abort()
  await settled
  expect(fetch).toHaveBeenCalledTimes(1)
})

it('reads a line split across chunks, and a last line with no newline', async () => {
  const body = new ReadableStream({
    start(c) {
      const enc = new TextEncoder()
      c.enqueue(enc.encode('{"type":"step","st'))
      c.enqueue(enc.encode('ep":"harm"}\n{"type":"end"}'))
      c.close()
    },
  })
  vi.stubGlobal('fetch', vi.fn(async () => new Response(body)))
  const events = []
  await stream('/api/ask', {}, undefined, (e) => events.push(e))
  expect(events).toEqual([{ type: 'step', step: 'harm' }, { type: 'end' }])
})

it('turns a 422’s field errors into one sentence', async () => {
  const detail = [{ msg: 'Value error, Ask a question.' }, { msg: 'Too long.' }]
  vi.stubGlobal('fetch', vi.fn(async () => new Response(JSON.stringify({ detail }), { status: 422 })))
  await expect(stream('/api/ask', {}, undefined, () => {})).rejects.toMatchObject({
    message: 'Ask a question. Too long.',
    status: 422,
  })
})

it('asks for a playbook by its folder and name, each part escaped', async () => {
  const fetch = vi.fn(async () => new Response('{}'))
  vi.stubGlobal('fetch', fetch)
  await getPlaybook('custom/team notes/run#1')
  expect(fetch).toHaveBeenCalledWith('/api/playbooks/custom/team%20notes/run%231')
})
