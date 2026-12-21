// @vitest-environment jsdom
import { describe, expect, it, vi } from 'vitest'
import { createSpeaker, rangeOf, sentencesOf, speechText } from './speech'

// The voice's side of the page: an answer cut into sentences, read one after another with
// the next made while one plays, and the sentence being read found in the answer as shown.

class FakeAudioContext {
  state = 'running'
  destination = {}
  resume() {
    return Promise.resolve()
  }
  createBuffer(channels, length, sampleRate) {
    const data = new Float32Array(length)
    return { length, sampleRate, getChannelData: () => data }
  }
  createBufferSource() {
    const source = {
      connect() {},
      start() {
        setTimeout(() => source.onended?.(), 0)
      },
      stop() {
        source.onended?.()
      },
    }
    return source
  }
}

const clip = () => ({ pcm: new Int16Array([0, 16384, -16384]).buffer, sampleRate: 24000 })
const until = (check) => vi.waitFor(() => expect(check()).toBe(true))

describe('sentences', () => {
  it('cuts an answer into its sentences, as offsets into it', () => {
    const text = 'Look for device-code sign-ins. Then check the token audience!  Done when both match?'
    const got = sentencesOf(text)
    expect(got.map((s) => s.text)).toEqual([
      'Look for device-code sign-ins.',
      'Then check the token audience!',
      'Done when both match?',
    ])
    expect(got.every((s) => text.slice(s.begin, s.end) === s.text)).toBe(true)
  })

  it('reads a fragment with the sentence after it, and a short last one with the one before', () => {
    const got = sentencesOf('1. Use the Entra sign-in logs for that, every day. Done.')
    expect(got.map((s) => s.text)).toEqual(['1. Use the Entra sign-in logs for that, every day. Done.'])
  })

  it('splits a sentence too long for one request at a space', () => {
    const long = `${'word '.repeat(400).trim()}.`
    const got = sentencesOf(long)
    expect(got.length).toBeGreaterThan(1)
    expect(got.every((s) => s.text.length <= 900 && !s.text.startsWith(' '))).toBe(true)
  })

  it('reads code as its words', () => {
    expect(speechText('Run `procdump` on it.')).toBe('Run procdump on it.')
  })
})

describe('the speaker', () => {
  const text = 'Look for device-code sign-ins in the logs. Then check the token audience for each one.'

  it('reads each sentence in turn, asking for the next while one plays, then rests', async () => {
    const synth = vi.fn(async () => clip())
    const speaker = createSpeaker({ synth, makeContext: () => new FakeAudioContext() })
    const seen = []
    speaker.subscribe(() => seen.push(`${speaker.getState().status}:${speaker.getState().index}`))
    speaker.play(7, text)
    expect(speaker.getState()).toMatchObject({ key: 7, status: 'loading' })
    await until(() => speaker.getState().status === 'idle')
    expect(synth.mock.calls.map(([a]) => a.text)).toEqual([
      'Look for device-code sign-ins in the logs.',
      'Then check the token audience for each one.',
    ])
    expect(seen).toContain('playing:0')
    expect(seen).toContain('playing:1')
    // Both were asked for before the first finished playing.
    expect(seen.indexOf('playing:0')).toBeLessThan(seen.indexOf('playing:1'))
  })

  it('stops at once, cancelling the sentences not yet made', async () => {
    let signal
    const synth = vi.fn(({ signal: s }) => {
      signal = s
      return new Promise(() => {})
    })
    const speaker = createSpeaker({ synth, makeContext: () => new FakeAudioContext() })
    speaker.play(1, text)
    speaker.stop()
    expect(signal.aborted).toBe(true)
    expect(speaker.getState()).toMatchObject({ key: null, status: 'idle' })
  })

  it('says why it couldn’t read, with the voice’s state', async () => {
    const paused = Object.assign(new Error('The voice is paused.'), { state: 'paused' })
    const speaker = createSpeaker({
      synth: vi.fn(async () => {
        throw paused
      }),
      makeContext: () => new FakeAudioContext(),
    })
    speaker.play(3, text)
    await until(() => speaker.getState().status === 'error')
    expect(speaker.getState()).toMatchObject({ key: 3, error: 'The voice is paused.', state: 'paused' })
  })

  it('says so when the browser has no audio', () => {
    const speaker = createSpeaker({
      synth: vi.fn(),
      makeContext: () => {
        throw new Error('no audio')
      },
    })
    speaker.play(2, text)
    expect(speaker.getState()).toMatchObject({ status: 'error', error: 'This browser can’t play audio.' })
  })
})

describe('the sentence being read, in the answer as shown', () => {
  it('finds it past the decorators’ labels and the citation numbers', () => {
    const p = document.createElement('p')
    p.innerHTML =
      '<mark>Use <a class="decorator"><span class="decorator__type">ATT&amp;CK</span>' +
      '<span class="decorator__value">T1003</span></a> to find it.</mark>' +
      '<sup class="rag-cite__n">⁠<button>1</button></sup> Then check the logs.'
    const text = speechText('Use `T1003` to find it. Then check the logs.')
    const [first, second] = sentencesOf(text)
    // The range runs from the sentence's first spoken character to its last; what lies
    // between (the chip's label) is highlighted with it.
    const a = rangeOf(p, text, first.begin, first.end)
    expect([a.startContainer.data, a.startOffset]).toEqual(['Use ', 0])
    expect([a.endContainer.data, a.endOffset]).toEqual([' to find it.', 12])
    const b = rangeOf(p, text, second.begin, second.end)
    expect([b.startContainer.data, b.startOffset]).toEqual([' Then check the logs.', 1])
    expect([b.endContainer.data, b.endOffset]).toEqual([' Then check the logs.', 21])
  })

  it('finds nothing when the page shows different words', () => {
    const p = document.createElement('p')
    p.textContent = 'Something else entirely.'
    expect(rangeOf(p, 'Use it.', 0, 7)).toBeNull()
  })
})
