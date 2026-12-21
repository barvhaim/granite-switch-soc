import { createContext, useCallback, useContext, useEffect, useMemo, useRef, useState } from 'react'
import { getAdapters, getConfig, triage } from './api.js'

// What the whole portal shares: the server's config, the adapter catalog, and each alert's
// triage run. A run lives here rather than in the alert page, so leaving the page doesn't
// stop it, and the queue can show each alert's verdict.

const Store = createContext(null)

const SAVED = 'gs-soc-runs'

function loadRuns() {
  try {
    const saved = JSON.parse(sessionStorage.getItem(SAVED) || '{}')
    // A run that was streaming when the tab closed didn't finish.
    for (const run of Object.values(saved)) if (run.status === 'running') run.status = 'stopped'
    return saved
  } catch {
    return {}
  }
}

// The step events of a run folded into one record per step, in pipeline order.
export function foldSteps(events, plan, meta = {}) {
  const steps = Object.fromEntries(
    (plan || []).map((name) => [name, { step: name, status: 'pending', adapters: meta[name]?.adapters || [] }]),
  )
  for (const e of events) {
    if (e.type !== 'step') continue
    steps[e.step] = { ...(steps[e.step] || {}), ...e }
  }
  return Object.values(steps)
}

export function StoreProvider({ children }) {
  const [config, setConfig] = useState(null)
  const [configError, setConfigError] = useState('')
  const [catalog, setCatalog] = useState(null)
  const [runs, setRuns] = useState(loadRuns)
  const controllers = useRef({})

  useEffect(() => {
    getConfig().then(setConfig, (e) => setConfigError(e.message))
    getAdapters().then(setCatalog, () => setCatalog({ items: [], groups: {}, error: 'unavailable' }))
  }, [])

  useEffect(() => {
    try {
      sessionStorage.setItem(SAVED, JSON.stringify(runs))
    } catch {
      // Storage full or blocked: the runs still live in memory.
    }
  }, [runs])

  const update = useCallback((id, fn) => setRuns((all) => ({ ...all, [id]: fn(all[id]) })), [])

  const startTriage = useCallback(
    async (alert, { checks, policy } = {}) => {
      controllers.current[alert.id]?.abort()
      const controller = new AbortController()
      controllers.current[alert.id] = controller
      const started = Date.now()
      update(alert.id, () => ({ status: 'running', events: [], result: null, error: '', checks, started }))
      try {
        await triage({
          alert,
          checks,
          policy,
          signal: controller.signal,
          onEvent: (event) =>
            update(alert.id, (run) => {
              if (event.type === 'result') return { ...run, result: event, status: 'done' }
              if (event.type === 'error') return { ...run, error: event.message, status: 'error' }
              if (event.type === 'starting') return { ...run, waiting: event }
              return { ...run, waiting: null, events: [...run.events, event] }
            }),
        })
        update(alert.id, (run) =>
          run.status === 'running' ? { ...run, status: run.result ? 'done' : 'error', error: run.error || (run.result ? '' : 'The triage ended early.') } : run,
        )
      } catch (error) {
        if (error.name === 'AbortError') {
          update(alert.id, (run) => ({ ...run, status: 'stopped', waiting: null }))
        } else {
          update(alert.id, (run) => ({ ...run, status: 'error', error: error.message, waiting: null }))
        }
      } finally {
        update(alert.id, (run) => ({ ...run, finished: Date.now() }))
      }
    },
    [update],
  )

  const stopTriage = useCallback((id) => controllers.current[id]?.abort(), [])

  // The adapter running right now, anywhere in the portal: what the switchboard lights.
  const live = useMemo(() => {
    const out = new Set()
    for (const run of Object.values(runs)) {
      if (run.status !== 'running') continue
      const last = new Map()
      for (const e of run.events) if (e.type === 'step') last.set(e.step, e)
      for (const e of last.values()) if (e.status === 'running') (e.adapters || []).forEach((a) => out.add(a))
    }
    return out
  }, [runs])

  const value = useMemo(
    () => ({ config, configError, catalog, runs, startTriage, stopTriage, live }),
    [config, configError, catalog, runs, startTriage, stopTriage, live],
  )
  return <Store.Provider value={value}>{children}</Store.Provider>
}

export function useStore() {
  return useContext(Store)
}
