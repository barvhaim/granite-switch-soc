import { useEffect, useSyncExternalStore } from 'react'
import { speak } from '../api/client'

// An answer read aloud, a sentence at a time: the voice server makes one sentence while the
// one before it plays, so the first is heard after one sentence's wait, not the whole
// answer's. One answer speaks at a time, page-wide, and the sentence being read is
// highlighted where the answer is shown.

// What the page shows as code is read as its words.
export const speechText = (text) => (text ?? '').replace(/`/g, '')

// Under this, a "sentence" is a fragment the segmenter split off ("1.", "Note:"), and it's
// read with the next one.
const SHORT = 12
// The server takes up to 1,000 characters; a sentence longer than this is split at a space.
const LONG = 900

// The answer's sentences as offsets into it, trimmed of the space between them.
export function sentencesOf(text) {
  const parts = []
  if (typeof Intl !== 'undefined' && Intl.Segmenter) {
    for (const s of new Intl.Segmenter('en', { granularity: 'sentence' }).segment(text)) {
      parts.push([s.index, s.index + s.segment.length])
    }
  } else {
    for (const m of text.matchAll(/[^.!?]+(?:[.!?]+["')\]]*|$)/g)) parts.push([m.index, m.index + m[0].length])
  }
  const out = []
  for (let [begin, end] of parts) {
    while (begin < end && /\s/.test(text[begin])) begin += 1
    while (end > begin && /\s/.test(text[end - 1])) end -= 1
    if (end <= begin) continue
    const prev = out[out.length - 1]
    if (prev && prev.end - prev.begin < SHORT) prev.end = end
    else out.push({ begin, end })
  }
  // A short last fragment belongs to the sentence before it.
  if (out.length > 1 && out[out.length - 1].end - out[out.length - 1].begin < SHORT) {
    out[out.length - 2].end = out.pop().end
  }
  const split = []
  for (const s of out) {
    let { begin } = s
    while (s.end - begin > LONG) {
      const cut = text.lastIndexOf(' ', begin + LONG)
      const at = cut > begin ? cut : begin + LONG
      split.push({ begin, end: at })
      begin = at
      while (begin < s.end && /\s/.test(text[begin])) begin += 1
    }
    split.push({ begin, end: s.end })
  }
  return split.map((s) => ({ ...s, text: text.slice(s.begin, s.end) }))
}

const HELD = 'The browser held the audio back. Press Listen to hear it.'

const IDLE = Object.freeze({ key: null, status: 'idle', index: -1, sentences: [], error: null })

export function createSpeaker({
  synth = speak,
  makeContext = () => new (window.AudioContext || window.webkitAudioContext)(),
} = {}) {
  let state = IDLE
  let ctx = null
  let run = null
  const listeners = new Set()
  const set = (change) => {
    state = change === IDLE ? IDLE : { ...state, ...change }
    listeners.forEach((l) => l())
  }

  // Browsers start audio only from a click or a key, so this runs in the handler that will
  // lead to speech: the Listen button, the toggle, or sending a question to be read.
  function unlock() {
    try {
      ctx ??= makeContext()
      if (ctx.state === 'suspended') ctx.resume().catch(() => {})
    } catch {
      ctx = null
    }
    return ctx
  }

  function stop() {
    if (run) {
      run.controller.abort()
      try {
        run.source?.stop()
      } catch {
        // Not started yet.
      }
      run = null
    }
    if (state !== IDLE) set(IDLE)
  }

  function playClip(me, { pcm, sampleRate }) {
    const samples = new Int16Array(pcm, 0, Math.floor(pcm.byteLength / 2))
    const buffer = ctx.createBuffer(1, Math.max(1, samples.length), sampleRate)
    const channel = buffer.getChannelData(0)
    for (let i = 0; i < samples.length; i += 1) channel[i] = samples[i] / 32768
    return new Promise((resolve) => {
      const source = ctx.createBufferSource()
      source.buffer = buffer
      source.connect(ctx.destination)
      source.onended = resolve
      me.source = source
      me.controller.signal.addEventListener('abort', resolve, { once: true })
      source.start()
    })
  }

  async function play(key, text) {
    stop()
    const sentences = sentencesOf(speechText(text))
    if (!sentences.length) return
    if (!unlock()) {
      set({ key, status: 'error', index: -1, sentences: [], error: 'This browser can’t play audio.' })
      return
    }
    const me = { controller: new AbortController(), source: null }
    run = me
    set({ key, status: 'loading', index: 0, sentences, error: null })
    // A context the browser holds suspended never advances, so a clip would never end.
    if (ctx.state !== 'running') {
      await Promise.race([ctx.resume().catch(() => {}), new Promise((r) => setTimeout(r, 1500))])
      if (run !== me) return
      if (ctx.state !== 'running') {
        run = null
        set({ status: 'error', index: -1, error: HELD })
        return
      }
    }
    const clips = []
    const clip = (i) => {
      clips[i] ??= synth({ text: sentences[i].text, signal: me.controller.signal })
      return clips[i]
    }
    try {
      for (let i = 0; i < sentences.length; i += 1) {
        const now = clip(i)
        // The next one is made while this one plays; its error waits until it's needed.
        if (i + 1 < sentences.length) clip(i + 1).catch(() => {})
        const audio = await now
        if (run !== me) return
        set({ status: 'playing', index: i })
        await playClip(me, audio)
        if (run !== me) return
      }
      run = null
      set(IDLE)
    } catch (err) {
      if (run !== me) return
      run = null
      if (err.name === 'AbortError') set(IDLE)
      else set({ status: 'error', index: -1, error: err.message, state: err.state || '' })
    }
  }

  return {
    play,
    stop,
    unlock,
    getState: () => state,
    subscribe: (listener) => {
      listeners.add(listener)
      return () => listeners.delete(listener)
    },
  }
}

export const speaker = createSpeaker()

export function useSpeech(s = speaker) {
  return useSyncExternalStore(s.subscribe, s.getState)
}

// The sentence being read, as offsets into the spoken text, when it's this answer's.
export function spokenRange(speech, key) {
  if (speech.key !== key || speech.status !== 'playing') return null
  return speech.sentences[speech.index] ?? null
}

// The spoken sentence highlighted in place by the CSS Custom Highlight API, which marks a
// range of text without changing the DOM React renders. The shown text is walked as it reads,
// skipping what isn't spoken: citation numbers and the decorators' type labels. If it
// doesn't add up to the spoken text, nothing is highlighted rather than the wrong words.
const HIGHLIGHT = 'ask-spoken'
const UNSPOKEN = '.rag-cite__n, .decorator__type, .ask-unsure__note'

export function rangeOf(root, text, begin, end) {
  const walker = document.createTreeWalker(root, NodeFilter.SHOW_TEXT, {
    acceptNode: (node) =>
      node.parentElement?.closest(UNSPOKEN) ? NodeFilter.FILTER_REJECT : NodeFilter.FILTER_ACCEPT,
  })
  const range = document.createRange()
  let at = 0
  let shown = ''
  let started = false
  let ended = false
  for (let node = walker.nextNode(); node; node = walker.nextNode()) {
    const next = at + node.data.length
    if (!started && begin >= at && begin < next) {
      range.setStart(node, begin - at)
      started = true
    }
    if (started && !ended && end > at && end <= next) {
      range.setEnd(node, end - at)
      ended = true
    }
    shown += node.data
    at = next
  }
  return started && ended && shown === text ? range : null
}

export function useSpokenHighlight(ref, text, range) {
  const begin = range?.begin
  const end = range?.end
  useEffect(() => {
    const el = ref.current
    if (begin == null || !el || typeof CSS === 'undefined' || !CSS.highlights) return undefined
    if (typeof Highlight === 'undefined') return undefined
    const found = rangeOf(el, text, begin, end)
    if (!found) return undefined
    CSS.highlights.set(HIGHLIGHT, new Highlight(found))
    return () => CSS.highlights.delete(HIGHLIGHT)
  }, [ref, text, begin, end])
}

// Whether each new answer is read as it arrives. Remembered in this browser only, and the
// page works the same if storage is blocked.
const KEY = 'gs-security.read-aloud'

export function readAloudSaved() {
  try {
    return window.localStorage.getItem(KEY) === '1'
  } catch {
    return false
  }
}

export function saveReadAloud(on) {
  try {
    window.localStorage.setItem(KEY, on ? '1' : '0')
  } catch {
    // Storage blocked: the setting lasts until the page reloads.
  }
}
