import { Button, Toggle } from '@carbon/react'
import { StopFilledAlt, VolumeUp, WarningAltFilled } from '@carbon/icons-react'
import { speaker as pageSpeaker, useSpeech } from '../lib/speech'

// Listen under an answer: it reads the answer aloud, a sentence at a time, and becomes Stop
// while it does. What it's doing is said at the end of the row, and why it couldn't on a line
// of its own, in words an analyst can act on.
export function Listen({ id, text, voice, speaker = pageSpeaker }) {
  const speech = useSpeech(speaker)
  const mine = speech.key === id
  const active = mine && ['loading', 'playing'].includes(speech.status)
  const total = mine ? speech.sentences.length : 0
  const status = !mine
    ? ''
    : speech.status === 'loading'
      ? 'Preparing the voice…'
      : speech.status === 'playing'
        ? total > 1
          ? `Reading sentence ${speech.index + 1} of ${total}`
          : 'Reading'
        : speech.status === 'error'
          ? speech.error
          : ''
  const by = voice?.name ? `, voiced by ${voice.name}` : ''
  return (
    <span className="ask-listen" data-state={mine ? speech.status : 'idle'}>
      <Button
        kind="ghost"
        size="sm"
        renderIcon={active ? StopFilledAlt : VolumeUp}
        aria-label={active ? 'Stop reading' : `Listen to this answer${by}`}
        title={voice?.name && !active ? `Voiced by ${voice.name}` : undefined}
        onClick={() => (active ? speaker.stop() : speaker.play(id, text))}
      >
        {active ? 'Stop' : 'Listen'}
      </Button>
      {/* The reply is a live region: progress is shown, not announced over the voice, and
          only a failure is read out. */}
      {mine && speech.status === 'error' ? (
        <span className="ask-listen__status ask-listen__status--error">
          <WarningAltFilled size={16} aria-hidden="true" />
          {status}
        </span>
      ) : (
        <span className="ask-listen__status" aria-hidden="true">
          {status}
        </span>
      )}
    </span>
  )
}

// Whether each new answer is read as it arrives, beside the composer, where the next
// question is asked. Turning it on is a click, which is what lets the page play audio later.
export function ReadAloud({ on, onChange, speaker = pageSpeaker }) {
  return (
    <Toggle
      id="ask-read-aloud"
      className="ask-read-aloud"
      size="sm"
      hideLabel
      labelText="Read answers aloud"
      toggled={on}
      onToggle={(next) => {
        if (next) speaker.unlock()
        else speaker.stop()
        onChange(next)
      }}
    />
  )
}
