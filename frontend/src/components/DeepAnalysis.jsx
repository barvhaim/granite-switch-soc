import { useEffect, useRef, useState } from 'react'
import { deepAttack } from '../lib/api.js'
import { Spinner, Technique } from './bits.jsx'

// mitre_attack_classification's reasoning as it streams, then its technique.
export default function DeepAnalysis({ commands, onClose }) {
  const [text, setText] = useState('')
  const [result, setResult] = useState(null)
  const [error, setError] = useState('')
  const [waiting, setWaiting] = useState(false)
  const box = useRef(null)

  useEffect(() => {
    const controller = new AbortController()
    deepAttack({
      commands,
      signal: controller.signal,
      onEvent: (e) => {
        if (e.type === 'reasoning') {
          setWaiting(false)
          setText((t) => t + e.delta)
        } else if (e.type === 'result') setResult(e)
        else if (e.type === 'starting') setWaiting(true)
        else if (e.type === 'error') setError(e.message)
      },
    }).catch((e) => e.name !== 'AbortError' && setError(e.message))
    return () => controller.abort()
  }, [commands])

  useEffect(() => {
    if (box.current) box.current.scrollTop = box.current.scrollHeight
  }, [text])

  return (
    <section className="deep" aria-live="polite">
      <header>
        <h2>Step-by-step ATT&CK analysis</h2>
        <button type="button" className="ghost-btn" onClick={onClose}>
          Close
        </button>
      </header>
      <p className="step__detail">
        mitre_attack_classification writes its reasoning before the technique, 500 to 1,300 tokens of it. It follows the
        structure of its training traces and can recall details that aren’t in the commands, so check it against them.
      </p>
      {waiting && <Spinner label="The endpoint is starting up" />}
      <div className="deep__text" ref={box}>
        {text || (!error && <Spinner label="Reading the commands" />)}
      </div>
      {result && (
        <p className="deep__result">
          <Technique t={result.output.technique} fallbackName={result.output.technique_name} />
          <span className="tone-faint">{(result.duration_ms / 1000).toFixed(1)} s</span>
        </p>
      )}
      {error && <p className="tone-danger">{error}</p>}
    </section>
  )
}
