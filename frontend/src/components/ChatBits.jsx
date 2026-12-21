import { useLayoutEffect, useRef } from 'react'
import { Button, IconButton } from '@carbon/react'
import { Renew, Send, StopFilledAlt } from '@carbon/icons-react'

// The composer, from the hub's Try it: one field with its send button inside, so typing and
// sending read as a single control.

// Eight squares in a ring: the assistant's mark. It turns only while the
// model is working, so the motion means something.
function AiDots({ busy }) {
  return (
    <svg
      className={busy ? 'chat-dots chat-dots--busy' : 'chat-dots'}
      viewBox="0 0 32 32"
      width="24"
      height="24"
      aria-hidden="true"
    >
      {Array.from({ length: 8 }, (_, i) => (
        <rect
          key={i}
          x="13.5"
          y="1.5"
          width="5"
          height="5"
          transform={`rotate(${i * 45} 16 16)`}
          opacity={0.45 + i * 0.075}
        />
      ))}
    </svg>
  )
}

export function ChatComposer({
  id,
  label,
  placeholder,
  value,
  onChange,
  onSend,
  onStop,
  busy = false,
  canSend,
  note,
  onReset,
  canReset,
  composeRef,
  tools,
  maxLength = 4000,
}) {
  const area = useRef(null)

  // One line until there's more to show, then it grows to a few lines and
  // scrolls, so a long question doesn't push the conversation off the page.
  useLayoutEffect(() => {
    const el = area.current
    if (!el) return undefined
    const fit = () => {
      el.style.height = 'auto'
      el.style.height = `${Math.min(el.scrollHeight, 160)}px`
    }
    fit()
    // Measured again when its width changes: a panel sliding open starts
    // narrow, and a height taken then would leave the field tall.
    let width = el.clientWidth
    const observer = new ResizeObserver(() => {
      if (el.clientWidth === width) return
      width = el.clientWidth
      fit()
    })
    observer.observe(el)
    return () => observer.disconnect()
  }, [value])

  return (
    <div className="chat-compose" ref={composeRef}>
      <div className="chat-compose__box">
        <AiDots busy={busy} />
        <label htmlFor={id} className="cds--visually-hidden">
          {label}
        </label>
        <textarea
          id={id}
          ref={area}
          className="chat-compose__input"
          rows={1}
          placeholder={placeholder}
          value={value}
          maxLength={maxLength}
          onChange={(event) => onChange(event.target.value)}
          onKeyDown={(event) => {
            if (event.key === 'Enter' && !event.shiftKey && !event.nativeEvent.isComposing) {
              event.preventDefault()
              onSend()
            }
          }}
        />
        {busy && onStop ? (
          <IconButton
            kind="ghost"
            size="md"
            label="Stop"
            align="top"
            className="chat-compose__send"
            onClick={onStop}
          >
            <StopFilledAlt />
          </IconButton>
        ) : (
          <IconButton
            kind="ghost"
            size="md"
            label="Send"
            align="top"
            className="chat-compose__send"
            onClick={() => onSend()}
            disabled={!canSend}
          >
            <Send />
          </IconButton>
        )}
      </div>
      <div className="chat-compose__row">
        {note && <p className="try-compose__note">{note}</p>}
        {tools}
        {/* Only once there's a conversation to clear: before that it's a dead control. */}
        {canReset && (
          <Button kind="ghost" size="sm" renderIcon={Renew} onClick={onReset} className="chat-compose__reset">
            New conversation
          </Button>
        )}
      </div>
    </div>
  )
}
