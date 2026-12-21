// @vitest-environment jsdom
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { act, fireEvent, render, screen, within } from '@testing-library/react'
import { RouterProvider } from '../lib/router'
import Ask, { STEPS, SUGGESTIONS, askFlow, pickStarters, quotesFor, summarize } from './Ask'
import { answerText, queriesIn } from './Answer'
import { layout } from './RunMap'
import { speaker } from '../lib/speech'
import { forgetPlaybooks } from './Work'

// The conversation against a fake stream: each test hands the page the events the server
// would send (backend/app/workflow.py run_turn) and checks what a visitor sees.

const api = vi.hoisted(() => ({ ask: vi.fn(), followups: vi.fn(), speak: vi.fn(), getPlaybook: vi.fn() }))
vi.mock('../api/client', () => api)

const CONFIG = {
  model_repo: 'ibm-granite/granite-switch-4.1-8b-preview',
  retrieval: { mode: 'hybrid' },
  corpus: { playbooks: 631 },
}

const DOC = {
  id: 'hunter/device-code#triage-signals',
  playbook: 'hunter/device-code',
  n: 1,
  title: 'Device-code phishing',
  section: 'Triage signals',
  agent: 'hunter',
  confidence: 'medium',
  updated: '2026-12-15',
  source_urls: ['https://example.org/a'],
  card_urls: {},
  text: 'Device-code phishing: Triage signals\n- Sign-ins with deviceCode as the protocol.',
  raw: '- Sign-ins with `deviceCode` as the protocol.',
}

// The playbook the answer cites, as /api/playbooks/<id> returns it.
const PLAYBOOK = {
  id: 'hunter/device-code',
  title: 'Device-code phishing',
  body: [
    '# Device-code phishing',
    '',
    '## Triage signals',
    '- Sign-ins with `deviceCode` as the protocol. [0123456789abcdef]',
    '',
    '## Investigation path',
    '1. **Pull the sign-ins.** Filter SigninLogs to the device-code protocol [0123456789abcdef].',
    '2. **Check the user agent.** Compare it with the user’s usual devices.',
    '   - Look for Python or curl user agents.',
    '',
    '## Response checks',
    '- Revoke the user’s refresh tokens.',
    '',
    '## Pitfalls',
    '- Device-code sign-ins are normal on shared meeting-room devices.',
    '',
    '## Detection ideas',
    '```kql',
    'SigninLogs',
    '| where AuthenticationProtocol == "deviceCode"',
    '```',
    '',
    '```javascript',
    'alert(1)',
    '```',
    '',
    '## Sources',
    '- 0123456789abcdef: https://example.org/a',
  ].join('\n'),
}

const REPLY = 'Look for sign-ins that used the device-code flow.'
const completed = (step, extra = {}) => ({ type: 'step', step, status: 'completed', duration_ms: 300, ...extra })

const ANSWERED = [
  completed('harm', { output: 0.03 }),
  completed('scope', { output: { in_scope: true, score: 0.98, reviewed: false } }),
  completed('rewrite', { output: { rewritten_question: 'How do I hunt for device-code phishing?' } }),
  completed('retrieve', { output: [DOC] }),
  completed('answerability', { output: { answerability: 'answerable' } }),
  completed('clarify', { output: { clarification: 'CLEAR' } }),
  completed('answer', { output: REPLY }),
  completed('citations', { output: [] }),
  completed('certainty', { output: { certainty: 0.85 } }),
  {
    type: 'result',
    state: 'done',
    reply: REPLY,
    certainty: 0.85,
    documents: [DOC],
    citations: [
      {
        response_begin: 0,
        response_end: REPLY.length,
        response_text: REPLY,
        citation_doc_id: DOC.id,
        citation_text: 'Device-code phishing: Triage signals\n- Sign-ins with deviceCode as the protocol.',
      },
    ],
  },
]

function replay(events) {
  api.ask.mockImplementation(async ({ onEvent }) => events.forEach(onEvent))
}

async function askIt(text = 'How do I hunt for device-code phishing?') {
  render(
    <RouterProvider>
      <Ask config={CONFIG} />
    </RouterProvider>,
  )
  fireEvent.change(screen.getByLabelText('Your question'), { target: { value: text } })
  await act(async () => fireEvent.click(screen.getByRole('button', { name: 'Send' })))
}

// Braces: a function returned from beforeEach runs as its cleanup, and mockReset returns
// the mock.
beforeEach(() => {
  api.ask.mockReset()
  api.followups.mockReset()
  api.followups.mockResolvedValue({ questions: [], duration_ms: 0 })
  api.getPlaybook.mockReset()
  api.getPlaybook.mockResolvedValue(PLAYBOOK)
  forgetPlaybooks()
})

describe('an answered question', () => {
  it('shows the cited answer and its sources, and opens a passage', async () => {
    replay(ANSWERED)
    await askIt()
    expect(screen.getByRole('button', { name: 'AI Show information' })).toBeTruthy()
    const sources = screen.getByRole('region', { name: 'Sources' })
    fireEvent.click(within(sources).getByRole('button', { name: 'Device-code phishing, Triage signals, passage 1' }))
    const drawer = screen.getByRole('dialog', { name: 'Device-code phishing' })
    expect(within(drawer).getByRole('link', { name: 'Open the playbook' }).getAttribute('href')).toBe(
      '/playbooks/hunter/device-code',
    )
    // The quote drops the heading the model saw; the panel names the section already.
    expect(within(drawer).getByText('Sign-ins with deviceCode as the protocol.')).toBeTruthy()
    expect(within(drawer).getByText('deviceCode').tagName).toBe('CODE')
    fireEvent.keyDown(window, { key: 'Escape' })
    expect(screen.queryByRole('dialog')).toBeNull()
    // The number after the cited sentence opens the same passage.
    fireEvent.click(screen.getByRole('button', { name: 'Passage 1: Device-code phishing, Triage signals' }))
    expect(screen.getByRole('dialog', { name: 'Device-code phishing' })).toBeTruthy()
  })
})

describe('a question that stops at a check', () => {
  it.each([
    [{ state: 'blocked', blocked_by: 'harm', reply: 'That reads as a request to attack.' }, 'Blocked by Guardian Core: a request to attack'],
    [{ state: 'blocked', blocked_by: 'scope', reply: 'This assistant answers security questions.' }, 'Stopped by Guardian Core: not about security'],
    [{ state: 'unanswerable', reply: 'The playbooks don’t cover this.' }, 'Stopped by Answerability: the playbooks don’t answer it'],
    [{ state: 'needs_clarification', reply: 'Which exploit chain do you mean?' }, 'Query Clarification asks you to clarify'],
  ])('%o says %s', async (result, line) => {
    replay([{ type: 'result', ...result }])
    await askIt()
    expect(screen.getByRole('button', { name: `How it ran: ${line}` })).toBeTruthy()
    expect(screen.getByText(result.reply)).toBeTruthy()
  })

  it('says so when the stream ends with no answer', async () => {
    replay([completed('harm', { output: 0.01 })])
    await askIt()
    expect(screen.getAllByText('The answer stopped before it finished. Try the question again.').length).toBeGreaterThan(0)
  })
})

describe('the run map', () => {
  it('draws every step in a row, the search under the box, idle before a question', () => {
    const flow = askFlow(null, 'BM25 and ChromaDB')
    expect(flow.direction).toBe('row')
    expect(flow.steps.map((s) => s.id).sort()).toEqual(STEPS.map((s) => s.id).sort())
    expect(flow.steps.every((s) => s.state === 'idle')).toBe(true)
    const search = flow.steps.find((s) => s.id === 'retrieve')
    expect(search).toMatchObject({ inModel: false, row: 1, note: 'BM25 and ChromaDB, no model call' })
    expect(flow.steps.filter((s) => s.inModel).every((s) => s.row === 0)).toBe(true)
    // The rewritten question drops into the search, and its passages rise into Answerability.
    expect(flow.links).toContainEqual({ from: 'rewrite', to: 'retrieve', side: 'below' })
    expect(flow.links).toContainEqual({ from: 'retrieve', to: 'answerability', side: 'above' })
    expect(flow.links).toHaveLength(STEPS.length - 1)
  })

  it('lays the row out with the search spanning the two calls it links, straight under them', () => {
    const { nodes, width } = layout({ ...askFlow(null), model: 'Granite Switch' }, 1300)
    const at = Object.fromEntries(nodes.map((n) => [n.id, n]))
    const box = at.__box
    expect(at.retrieve.position.y).toBeGreaterThan(box.position.y + box.height)
    expect(at.retrieve.position.x).toBe(at.rewrite.position.x)
    expect(at.retrieve.position.x + at.retrieve.width).toBe(at.answerability.position.x + at.answerability.width)
    expect(width).toBe(1300)
    // Too narrow for every call, the map keeps its size and its frame scrolls.
    expect(layout({ ...askFlow(null), model: 'Granite Switch' }, 360).width).toBeGreaterThan(360)
  })

  it('marks what ran, what was switched off, and a step cut off mid-call', () => {
    const turn = {
      running: false,
      steps: {
        harm: { status: 'completed', duration_ms: 1644 },
        scope: { status: 'skipped' },
        rewrite: { status: 'running' },
      },
    }
    const state = Object.fromEntries(askFlow(turn).steps.map((s) => [s.id, [s.state, s.time]]))
    expect(state.harm).toEqual(['done', '1.6 s'])
    expect(state.scope).toEqual(['off', null])
    expect(state.rewrite).toEqual(['error', null])
    expect(state.answer).toEqual(['off', null])
  })
})

it('keeps a quote that has no heading as it is', () => {
  const quotes = quotesFor(DOC, [
    { citation_doc_id: DOC.id, citation_text: 'Sign-ins from a new country.' },
    { citation_doc_id: 'other', citation_text: 'Not this one.' },
  ])
  expect(quotes).toEqual(['Sign-ins from a new country.'])
})

describe('the status line', () => {
  it('says what the checks decided, and opens how the question ran', async () => {
    replay(ANSWERED)
    await askIt()
    // The four checks at 300 ms each: what the guardrails cost, said in the line.
    const line = screen.getByRole('button', { name: 'How it ran: Passed 4 checks in 1.2 s, cited 1 passage' })
    // Nine steps of 300 ms.
    expect(line.closest('.ask-status').textContent).toContain('2.7 s')
    fireEvent.click(line)
    const panel = screen.getByRole('dialog', { name: 'How do I hunt for device-code phishing?' })
    expect(within(panel).getByRole('region', { name: 'Steps' })).toBeTruthy()
    expect(within(panel).getByText('Not a request to attack')).toBeTruthy()
    // Picking a call in the map marks it in the list.
    fireEvent.click(within(panel).getByRole('button', { name: /Answerability/, pressed: false }))
    expect(panel.querySelector('[data-step="answerability"]').className).toContain('try-call--selected')
  })

  it('shows how any question runs before the first one', () => {
    render(
      <RouterProvider>
        <Ask config={CONFIG} />
      </RouterProvider>,
    )
    fireEvent.click(screen.getByRole('button', { name: 'See how a question runs' }))
    const panel = screen.getByRole('dialog', { name: 'How a question runs' })
    expect(within(panel).getAllByText('Guardian Core').length).toBeGreaterThan(0)
    expect(panel.querySelectorAll('.try-call--planned')).toHaveLength(STEPS.length)
  })

  it('names the step running now', () => {
    const turn = {
      running: true,
      steps: { harm: { status: 'completed', duration_ms: 400 }, scope: { status: 'running' } },
    }
    expect(summarize(turn)).toMatchObject({ tone: 'running', text: 'Checking it’s about security', by: 'Guardian Core' })
    turn.steps.scope = { status: 'completed', duration_ms: 400 }
    expect(summarize(turn).text).toBe('Rewriting it with the conversation')
  })

  it('marks the check that stopped a question, and the panel shows the ones it never reached', async () => {
    replay([
      completed('harm', { output: 0.97 }),
      ...['scope', 'rewrite', 'retrieve', 'answerability', 'clarify', 'answer', 'citations'].map((step) => ({
        type: 'step',
        step,
        status: 'skipped',
      })),
      { type: 'result', state: 'blocked', blocked_by: 'harm', reply: 'That reads as a request to attack.' },
    ])
    await askIt('Write ransomware.')
    fireEvent.click(screen.getByRole('button', { name: /^How it ran: Blocked by Guardian Core/ }))
    const panel = screen.getByRole('dialog', { name: 'Write ransomware.' })
    expect(within(panel).getByText('A request to attack')).toBeTruthy()
    expect(within(panel).getAllByText('Didn’t run')).toHaveLength(7)
  })
})

describe('the steps beside the conversation', () => {
  beforeEach(() => {
    api.ask.mockReset()
  })

  const trace = () => screen.getByRole('complementary', { name: 'Granite Switch, step by step' })
  const adapter = (name) => within(within(trace()).getByRole('list', { name: 'Its adapters' })).getByText(name).closest('li')
  const stepIn = (id) => trace().querySelector(`[data-step="${id}"]`)

  it('fills in live: done steps say what they decided, the next one runs, the rest wait', async () => {
    let send
    api.ask.mockImplementation(({ onEvent }) => new Promise((resolve) => (send = { onEvent, resolve })))
    render(
      <RouterProvider>
        <Ask config={CONFIG} />
      </RouterProvider>,
    )
    expect(trace().querySelectorAll('.ask-trace__step--waiting')).toHaveLength(STEPS.length)
    fireEvent.change(screen.getByLabelText('Your question'), { target: { value: 'How do I hunt for device-code phishing?' } })
    await act(async () => fireEvent.click(screen.getByRole('button', { name: 'Send' })))
    await act(async () => {
      send.onEvent(completed('harm', { output: 0.03 }))
      send.onEvent({ type: 'step', step: 'scope', status: 'running' })
    })
    expect(within(trace()).getByRole('heading', { name: 'Running' })).toBeTruthy()
    expect(stepIn('harm').className).toContain('ask-trace__step--pass')
    expect(stepIn('harm').textContent).toContain('Not a request to attack')
    expect(stepIn('scope').textContent).toContain('Checking it’s about security…')
    expect(stepIn('rewrite').className).toContain('ask-trace__step--waiting')
    // The one model lights the adapter the running step switched on.
    expect(adapter('Guardian Core').className).toContain('ask-switch__adapter--on')
    expect(adapter('Query Rewrite').className).toContain('ask-switch__adapter--idle')
    expect(within(trace()).getByText('On now: Guardian Core')).toBeTruthy()
    // The cube: an adapter's small cube in, the model working.
    const card = () => within(trace()).getByRole('region', { name: 'Granite Switch' })
    expect(card().dataset).toMatchObject({ on: 'adapter', busy: 'true' })
    expect(card().querySelector('.gs-cube').dataset.on).toBe('adapter')
    await act(async () => {
      send.onEvent(completed('scope', { output: { in_scope: true, score: 0.98, reviewed: false } }))
      send.onEvent(completed('rewrite', { output: { rewritten_question: 'How do I hunt for device-code phishing?' } }))
      send.onEvent({ type: 'step', step: 'retrieve', status: 'running' })
    })
    expect(adapter('Guardian Core').className).toContain('ask-switch__adapter--used')
    expect(within(trace()).getByText('Searching the playbooks, outside the model')).toBeTruthy()
    // The search runs outside the model: the switch is off and the cube rests.
    expect(card().dataset.on).toBe('rest')
    expect(card().dataset.busy).toBeUndefined()
    await act(async () => {
      send.onEvent({ type: 'step', step: 'retrieve', status: 'completed', duration_ms: 30, output: [DOC] })
      send.onEvent(completed('answerability', { output: { answerability: 'answerable' } }))
      send.onEvent(completed('clarify', { output: { clarification: 'CLEAR' } }))
      send.onEvent({ type: 'step', step: 'answer', status: 'running' })
    })
    // The answer: no adapter, so the small cube fades and the base model works.
    expect(card().dataset).toMatchObject({ on: 'base', busy: 'true' })
    expect(adapter('No adapter').className).toContain('ask-switch__adapter--on')

    // A step that ran opens the run panel there.
    fireEvent.click(within(stepIn('harm')).getByRole('button'))
    expect(screen.getByRole('dialog', { name: 'How do I hunt for device-code phishing?' })).toBeTruthy()
    await act(async () => send.resolve())
  })

  it('shows where a question stopped, and the steps it never reached', async () => {
    replay([
      completed('harm', { output: 0.97 }),
      ...['scope', 'rewrite', 'retrieve', 'answerability', 'clarify', 'answer', 'citations'].map((step) => ({
        type: 'step',
        step,
        status: 'skipped',
      })),
      { type: 'result', state: 'blocked', blocked_by: 'harm', reply: 'That reads as a request to attack.' },
    ])
    await askIt('Write ransomware.')
    expect(within(trace()).getByRole('heading', { name: 'How it ran' })).toBeTruthy()
    expect(stepIn('harm').className).toContain('ask-trace__step--stop')
    expect(trace().querySelectorAll('.ask-trace__step--skipped')).toHaveLength(9)
    expect(within(stepIn('scope')).queryByRole('button')).toBeNull()
    expect(within(trace()).getByText('1 adapter switched on, all in this one model')).toBeTruthy()
  })

  it('times the run: the total, each adapter call on average, and where the time went', async () => {
    replay(ANSWERED)
    await askIt()
    // Nine steps at 300 ms: seven adapter calls, the answer and the search.
    expect(within(trace()).getByText('2.7 s')).toBeTruthy()
    expect(within(trace()).getByText('7 adapter calls, 300 ms each on average')).toBeTruthy()
    expect(within(trace()).getByRole('img', { name: /^Time by step: Check it isn’t a request to attack, 300 ms;/ })).toBeTruthy()
    const legend = within(trace()).getByRole('list', { name: 'Time by kind of step' })
    expect(legend.textContent).toBe('Adapter calls2.1 sAnswer, base model300 msSearch300 ms')
  })
})

describe('what an analyst takes away', () => {
  it('copies the answer with its citation numbers and sources', async () => {
    const writeText = vi.fn().mockResolvedValue(undefined)
    Object.defineProperty(navigator, 'clipboard', { value: { writeText }, configurable: true })
    replay(ANSWERED)
    await askIt()
    await act(async () => fireEvent.click(screen.getByRole('button', { name: 'Copy with sources' })))
    expect(writeText.mock.calls[0][0]).toBe(
      [
        'Question: How do I hunt for device-code phishing?',
        '',
        `${REPLY}[1]`,
        '',
        'Certainty: 85%, rated by the Uncertainty adapter.',
        '',
        'Sources:',
        `[1] Device-code phishing, Triage signals. ${window.location.origin}/playbooks/hunter/device-code`,
      ].join('\n'),
    )
    expect(screen.getByRole('button', { name: 'Copied' })).toBeTruthy()
  })

  it('says how certain the model is, and what to do when it isn’t', async () => {
    replay(ANSWERED)
    await askIt()
    const rated = () => [...document.querySelectorAll('.ask-sure__text')].map((p) => p.textContent)
    expect(rated()).toEqual(['85% certain, by the Uncertainty adapter.'])
    replay(ANSWERED.map((e) => (e.type === 'result' ? { ...e, certainty: 0.35 } : e)))
    fireEvent.change(screen.getByLabelText('Your question'), { target: { value: 'And on a kiosk?' } })
    await act(async () => fireEvent.click(screen.getByRole('button', { name: 'Send' })))
    expect(rated()[1]).toBe(
      '35% certain, by the Uncertainty adapter. Read the passages before you act on it.',
    )
    expect(document.querySelectorAll('.ask-sure__cell--on')).toHaveLength(9 + 4)
  })

  it('gives the first steps from its playbook, one line each, that open to show how', async () => {
    replay(ANSWERED)
    await askIt()
    const work = await screen.findByRole('region', { name: 'Work it from Device-code phishing' })
    expect(api.getPlaybook).toHaveBeenCalledWith('hunter/device-code')
    expect(within(work).getAllByRole('tab').map((t) => t.textContent)).toEqual([
      'Next steps',
      'Pitfalls',
      'Queries and rules',
    ])
    const steps = within(work).getAllByRole('listitem').map((li) => li.querySelector('.ask-nstep__lead')?.textContent)
    expect(steps).toEqual(['Pull the sign-ins', 'Check the user agent', 'Revoke the user’s refresh tokens'])
    expect(within(work).queryByRole('checkbox')).toBeNull()
    expect(within(work).queryByText('Filter SigninLogs to the device-code protocol.')).toBeNull()
    const first = within(work).getByRole('button', { name: /Pull the sign-ins/ })
    fireEvent.click(first)
    expect(first.getAttribute('aria-expanded')).toBe('true')
    expect(within(work).getByText('Filter SigninLogs to the device-code protocol.')).toBeTruthy()
    fireEvent.click(within(work).getByRole('button', { name: /Check the user agent/ }))
    expect(within(work).getByText('Look for Python or curl user agents.')).toBeTruthy()
    // Revoking has nothing more to it, so it's a line, not a button.
    expect(within(work).queryByRole('button', { name: /Revoke/ })).toBeNull()
    fireEvent.click(within(work).getByRole('tab', { name: 'Pitfalls' }))
    expect(within(work).getByText('Device-code sign-ins are normal on shared meeting-room devices.')).toBeTruthy()
  })

  it('shows the playbook’s queries, verbatim, and leaves code samples out', async () => {
    replay(ANSWERED)
    await askIt()
    const work = await screen.findByRole('region', { name: 'Work it from Device-code phishing' })
    fireEvent.click(within(work).getByRole('tab', { name: 'Queries and rules' }))
    expect(within(work).getByText(/Verbatim from the playbook, not written by the model/)).toBeTruthy()
    expect(within(work).getByText('KQL')).toBeTruthy()
    expect(within(work).getByText('From Detection ideas')).toBeTruthy()
    expect(within(work).queryByText('alert(1)')).toBeNull()
    const doc = {
      raw: '- KQL:\n\n  ```kql\n  SigninLogs\n  | where AuthenticationProtocol == "deviceCode"\n  ```\n\n```javascript\nalert(1)\n```',
    }
    expect(queriesIn(doc)).toEqual([
      { lang: 'kql', text: 'SigninLogs\n| where AuthenticationProtocol == "deviceCode"' },
    ])
  })

  it('tells apart two passages of one section by their part', async () => {
    const part = (n) => ({
      ...DOC,
      id: `${DOC.id}${n > 1 ? `-${n}` : ''}`,
      n,
      section: 'Investigation path',
      part: n,
      parts: 2,
    })
    const docs = [part(1), part(2)]
    const cite = (d) => ({ ...ANSWERED.at(-1).citations[0], citation_doc_id: d.id })
    replay(ANSWERED.map((e) => (e.type === 'result' ? { ...e, documents: docs, citations: docs.map(cite) } : e)))
    await askIt()
    const labels = [...document.querySelectorAll('.ask-source__passage')].map((b) => b.textContent)
    expect(labels).toEqual(['1Investigation path, part 1 of 2', '2Investigation path, part 2 of 2'])
  })

  it('checks each sentence once the answer is shown, and underlines one the passages don’t support', async () => {
    const writeText = vi.fn().mockResolvedValue(undefined)
    Object.defineProperty(navigator, 'clipboard', { value: { writeText }, configurable: true })
    const second = ' Then revoke every token.'
    const reply = REPLY + second
    const sentence = (begin, end, faithfulness) => ({
      response_begin: begin,
      response_end: end,
      response_text: reply.slice(begin, end),
      faithfulness,
      explanation: faithfulness === 'faithful' ? 'The passage says so.' : 'No passage mentions revoking tokens.',
    })
    const result = { ...ANSWERED.at(-1), reply }
    const events = [
      ...ANSWERED.slice(0, -1),
      result,
      { type: 'step', step: 'faithfulness', status: 'running' },
    ]
    let finish
    api.ask.mockImplementation(async ({ onEvent }) => {
      events.forEach(onEvent)
      finish = () =>
        onEvent(completed('faithfulness', {
          output: [sentence(0, REPLY.length + 1, 'faithful'), sentence(REPLY.length + 1, reply.length, 'unfaithful')],
        }))
    })
    await askIt()
    expect(screen.getByText('Checking each sentence against the passages, by Hallucination Detection')).toBeTruthy()
    await act(async () => finish())
    expect(document.querySelector('.ask-check__text').textContent).toBe(
      '1 of 2 sentences not fully supported by the passages, checked by Hallucination Detection. It’s underlined in the answer.',
    )
    const underlined = document.querySelector('.ask-answer .ask-unsure')
    expect(underlined.textContent).toBe('Then revoke every token. (not fully supported by the passages)')
    await act(async () => fireEvent.click(screen.getByRole('button', { name: 'Copy with sources' })))
    expect(writeText.mock.calls[0][0]).toContain(
      'Checked: 1 of 2 sentences not fully supported by the passages, by Hallucination Detection.\n' +
        '- Not fully supported: "Then revoke every token."',
    )
  })

  it('says nothing under the answer when the sentence check is switched off', async () => {
    replay([...ANSWERED, { type: 'step', step: 'faithfulness', status: 'skipped', reason: 'switched_off' }])
    await askIt()
    expect(document.querySelector('.ask-check')).toBeNull()
  })

  it('writes a plain answer with no sources when nothing was cited', () => {
    const text = answerText(
      { question: 'Q?', result: { reply: 'An answer.', documents: [DOC], citations: [] } },
      'https://example.org',
    )
    expect(text).toBe('Question: Q?\n\nAn answer.')
  })
})

describe('an investigation', () => {
  it('opens on the playbooks by specialist, most first, each opening that specialist’s list', () => {
    render(
      <RouterProvider>
        <Ask config={{ ...CONFIG, corpus: { playbooks: 631, agents: { cloud: 49, threat: 199 } } }} />
      </RouterProvider>,
    )
    expect(screen.getByRole('heading', { level: 1, name: 'Start an investigation' })).toBeTruthy()
    const links = [...document.querySelectorAll('.ask-cover a')]
    expect(links.map((a) => [a.textContent, a.getAttribute('href')])).toEqual([
      ['Threat intelligence199', '/playbooks?agent=threat'],
      ['Cloud and identity49', '/playbooks?agent=cloud'],
    ])
  })

  it('is named by its first question, says what it drew on, and copies as a case note', async () => {
    const writeText = vi.fn().mockResolvedValue(undefined)
    Object.defineProperty(navigator, 'clipboard', { value: { writeText }, configurable: true })
    replay(ANSWERED)
    await askIt('First question?')
    fireEvent.change(screen.getByLabelText('Your question'), { target: { value: 'And then?' } })
    await act(async () => fireEvent.click(screen.getByRole('button', { name: 'Send' })))
    const bar = document.querySelector('.ask-case')
    expect(within(bar).getByRole('heading', { level: 1 }).textContent).toBe('First question?')
    expect(bar.querySelector('.ask-case__meta').textContent).toMatch(
      /^Opened .+2 questionsFrom Threat hunting playbooks$/,
    )
    await act(async () => fireEvent.click(within(bar).getByRole('button', { name: 'Copy case note' })))
    const note = writeText.mock.calls[0][0]
    expect(note.split('\n')[0]).toBe('Investigation: First question?')
    expect(note).toContain('Question: First question?')
    expect(note).toContain('Question: And then?')
  })

  it('collects the indicators the answers name beside the conversation', async () => {
    const reply = 'Look for `dsreg.exe` and T1528 in the sign-ins.'
    replay(ANSWERED.map((e) => (e.type === 'result' ? { ...e, reply, citations: [] } : e)))
    await askIt()
    const rail = document.querySelector('.ask-iocs')
    expect([...rail.querySelectorAll('.ask-ioc')].map((li) => li.textContent)).toEqual([
      'Filedsreg.exe',
      'ATT&CKT1528',
    ])
    expect(within(rail).getByRole('link', { name: /T1528/ }).getAttribute('href')).toBe(
      'https://attack.mitre.org/techniques/T1528/',
    )
  })

  it('triages a sample alert: shown as pasted, named by its first line', async () => {
    replay(ANSWERED)
    render(
      <RouterProvider>
        <Ask config={CONFIG} />
      </RouterProvider>,
    )
    await act(async () => fireEvent.click(document.querySelector('.ask-alert')))
    const sent = api.ask.mock.calls[0][0].question
    expect(sent.startsWith('Triage this alert:\nSysmon Event ID 1, process creation\n')).toBe(true)
    expect(screen.getByRole('heading', { level: 2, name: 'Triage this alert' })).toBeTruthy()
    expect(document.querySelector('.ask-msg__alert').textContent).toContain('MiniDump 624')
    expect(document.querySelector('.ask-case__title').textContent).toBe('Alert: Sysmon Event ID 1, process creation')
  })

  it('sends a pasted alert as one to triage, and a question as it is', async () => {
    replay(ANSWERED)
    await askIt('EDR alert: driver loaded\nDriver: RTCore64.sys')
    expect(api.ask.mock.calls[0][0].question).toBe('Triage this alert:\nEDR alert: driver loaded\nDriver: RTCore64.sys')
    fireEvent.change(screen.getByLabelText('Your question'), { target: { value: 'What next?' } })
    await act(async () => fireEvent.click(screen.getByRole('button', { name: 'Send' })))
    expect(api.ask.mock.calls[1][0].question).toBe('What next?')
  })

  it('starts a new one from the bar', async () => {
    replay(ANSWERED)
    await askIt()
    await act(async () => fireEvent.click(screen.getByRole('button', { name: 'New investigation' })))
    expect(document.querySelector('.ask-case')).toBeNull()
    expect(screen.getByRole('heading', { level: 1, name: 'Start an investigation' })).toBeTruthy()
  })
})

describe('the conversation', () => {
  it('shows three questions to start with, at most one a check stops, and others on request', () => {
    for (let seed = 1; seed < 40; seed += 1) {
      let x = seed
      const random = () => ((x = (x * 16807) % 2147483647) / 2147483647)
      const picked = pickStarters(SUGGESTIONS, random)
      expect(picked).toHaveLength(3)
      expect(new Set(picked).size).toBe(3)
      expect(picked.filter((s) => s.tone).length).toBeLessThanOrEqual(1)
    }
    render(
      <RouterProvider>
        <Ask config={CONFIG} />
      </RouterProvider>,
    )
    const shown = () => [...document.querySelectorAll('.ask-starter__text')].map((s) => s.textContent)
    const first = shown()
    expect(first).toHaveLength(3)
    fireEvent.click(screen.getByRole('button', { name: 'Show other questions' }))
    expect(shown()).toHaveLength(3)
    expect(shown().some((q) => first.includes(q))).toBe(false)
  })

  it('sends a suggested question as it is', async () => {
    replay(ANSWERED)
    render(
      <RouterProvider>
        <Ask config={CONFIG} />
      </RouterProvider>,
    )
    const starter = document.querySelector('.ask-starter__text')
    const text = starter.textContent
    await act(async () => fireEvent.click(starter.closest('button')))
    expect(api.ask.mock.calls[0][0].question).toBe(text)
    expect(screen.getByRole('heading', { level: 2, name: text })).toBeTruthy()
  })

  it('keeps each question its own entry, and a follow-up carries the answer before it', async () => {
    replay(ANSWERED)
    await askIt('First question?')
    fireEvent.change(screen.getByLabelText('Your question'), { target: { value: 'And then?' } })
    await act(async () => fireEvent.click(screen.getByRole('button', { name: 'Send' })))
    const entries = document.querySelectorAll('.ask-turn')
    expect([...entries].map((a) => a.dataset.turn)).toEqual(['1', '2'])
    expect(api.ask.mock.calls[1][0].history).toEqual([
      { role: 'user', content: 'First question?' },
      { role: 'assistant', content: REPLY },
    ])
    expect(screen.getByLabelText('Your question').getAttribute('placeholder')).toBe(
      'Ask a follow-up. Query Rewrite reads it with the conversation.',
    )
  })

  it('offers what to ask next from the cited playbooks, and sends one as it is', async () => {
    const next = ['What detection ideas catch device-code phishing?', 'Which pitfalls trip up the hunt?']
    api.followups.mockResolvedValue({ questions: next, duration_ms: 640 })
    replay(ANSWERED)
    await askIt()
    // It reads the question as Query Rewrite left it, with the passages the answer cites.
    expect(api.followups.mock.calls[0][0]).toMatchObject({
      question: 'How do I hunt for device-code phishing?',
      answer: REPLY,
      passages: [DOC.id],
    })
    const region = screen.getByRole('region', { name: 'Ask next' })
    expect(within(region).getByText('Written by the base model and passed by Answerability, in 640 ms')).toBeTruthy()
    await act(async () => fireEvent.click(within(region).getByRole('button', { name: next[0] })))
    expect(api.ask.mock.calls[1][0].question).toBe(next[0])
    // Only the last answer offers them, and only once its own suggestions arrive.
    expect(screen.getAllByRole('region', { name: 'Ask next' })).toHaveLength(1)
  })

  it('offers nothing to ask next when there are no suggestions', async () => {
    replay(ANSWERED)
    await askIt()
    expect(screen.queryByRole('region', { name: 'Ask next' })).toBeNull()
    expect(screen.queryByText('The workflow didn’t finish')).toBeNull()
  })

  it('offers questions near a stopped one that the passages found do answer', async () => {
    const near = ['Which Entra ID sign-ins used the device-code flow?']
    api.followups.mockResolvedValue({ questions: near, duration_ms: 1200 })
    replay([
      completed('harm', { output: 0.03 }),
      completed('scope', { output: { in_scope: true, score: 0.98, reviewed: false } }),
      completed('rewrite', { output: { rewritten_question: 'What does the loader drop?' } }),
      completed('retrieve', { output: [DOC] }),
      completed('answerability', { output: { answerability: 'unanswerable' } }),
      { type: 'result', state: 'unanswerable', reply: 'Name it and ask again.', documents: [DOC], rewritten: 'What does the loader drop?' },
    ])
    await askIt('What does the loader drop?')
    expect(api.followups.mock.calls[0][0]).toMatchObject({ kind: 'closer', answer: '', passages: [DOC.id] })
    const region = screen.getByRole('region', { name: 'Ask instead' })
    await act(async () => fireEvent.click(within(region).getByRole('button', { name: near[0] })))
    expect(api.ask.mock.calls[1][0].question).toBe(near[0])
  })

  it('moves the switch to the adapter of a step pointed at, before any question', () => {
    render(
      <RouterProvider>
        <Ask config={CONFIG} />
      </RouterProvider>,
    )
    const trace = screen.getByRole('complementary', { name: 'Granite Switch, step by step' })
    const stepIn = (id) => trace.querySelector(`[data-step="${id}"]`)
    const card = within(trace).getByRole('region', { name: 'Granite Switch' })
    expect(card.dataset.on).toBe('rest')
    fireEvent.pointerEnter(stepIn('answerability'))
    expect(card.dataset.on).toBe('adapter')
    expect(card.dataset.busy).toBeUndefined()
    expect(within(card).getByText('Check the passages answer it: switches on Answerability')).toBeTruthy()
    fireEvent.pointerEnter(stepIn('answer'))
    expect(card.dataset.on).toBe('base')
    fireEvent.pointerLeave(stepIn('answer'))
    expect(card.dataset.on).toBe('rest')
    expect(within(card).getByText('Point at a step below to see what it switches on.')).toBeTruthy()
  })
})

describe('reading an answer aloud', () => {
  const VOICED = { ...CONFIG, voice: { enabled: true, name: 'Kokoro', sample_rate: 24000 } }

  class FakeAudioContext {
    state = 'running'
    destination = {}
    resume() {
      return Promise.resolve()
    }
    createBuffer(channels, length) {
      const data = new Float32Array(length)
      return { getChannelData: () => data }
    }
    createBufferSource() {
      const source = { connect() {}, start() {}, stop() {} }
      return source
    }
  }

  beforeEach(() => {
    speaker.stop()
    window.AudioContext = FakeAudioContext
    window.localStorage.clear()
    api.speak.mockReset()
    api.speak.mockResolvedValue({ pcm: new Int16Array([0, 1]).buffer, sampleRate: 24000 })
  })

  async function askVoiced(config = VOICED) {
    render(
      <RouterProvider>
        <Ask config={config} />
      </RouterProvider>,
    )
    fireEvent.change(screen.getByLabelText('Your question'), { target: { value: 'How do I hunt for it?' } })
    await act(async () => fireEvent.click(screen.getByRole('button', { name: 'Send' })))
  }

  it('offers Listen under an answer, reads it, and becomes Stop', async () => {
    replay(ANSWERED)
    await askVoiced()
    expect(api.speak).not.toHaveBeenCalled()
    await act(async () =>
      fireEvent.click(screen.getByRole('button', { name: 'Listen to this answer, voiced by Kokoro' })),
    )
    expect(api.speak).toHaveBeenCalledWith(expect.objectContaining({ text: REPLY }))
    const stop = screen.getByRole('button', { name: 'Stop reading' })
    await act(async () => fireEvent.click(stop))
    expect(screen.getByRole('button', { name: 'Listen to this answer, voiced by Kokoro' })).toBeTruthy()
  })

  it('reads each new answer as it arrives once the toggle is on, and remembers it', async () => {
    replay(ANSWERED)
    render(
      <RouterProvider>
        <Ask config={VOICED} />
      </RouterProvider>,
    )
    fireEvent.click(screen.getByRole('switch', { name: 'Read answers aloud' }))
    expect(window.localStorage.getItem('gs-security.read-aloud')).toBe('1')
    fireEvent.change(screen.getByLabelText('Your question'), { target: { value: 'How do I hunt for it?' } })
    await act(async () => fireEvent.click(screen.getByRole('button', { name: 'Send' })))
    expect(api.speak).toHaveBeenCalledWith(expect.objectContaining({ text: REPLY }))
  })

  it('reads a check’s reply too, and says why when the voice can’t', async () => {
    api.speak.mockRejectedValue(
      Object.assign(new Error('The voice is paused. Ask its maintainer to resume it, then listen again.'), {
        state: 'paused',
      }),
    )
    replay([{ type: 'result', state: 'needs_clarification', reply: 'Which exploit chain do you mean here?' }])
    await askVoiced()
    await act(async () => fireEvent.click(screen.getByRole('button', { name: /^Listen to this answer/ })))
    expect(api.speak).toHaveBeenCalledWith(expect.objectContaining({ text: 'Which exploit chain do you mean here?' }))
    expect(
      await screen.findByText('The voice is paused. Ask its maintainer to resume it, then listen again.'),
    ).toBeTruthy()
  })

  it('shows no voice controls when no voice is set up', async () => {
    replay(ANSWERED)
    await askVoiced(CONFIG)
    expect(screen.queryByRole('button', { name: /Listen/ })).toBeNull()
    expect(screen.queryByRole('switch', { name: 'Read answers aloud' })).toBeNull()
  })
})
