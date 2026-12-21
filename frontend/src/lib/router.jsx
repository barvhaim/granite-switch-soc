import {
  createContext,
  forwardRef,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useState,
} from 'react'

// A dozen lines of history API instead of a router dependency: the hub has
// three routes and no nested layouts. Adapter pages need real URLs so they can
// be linked and shared; nginx and Vite both fall back to index.html for them.

const RouterContext = createContext(null)

function snapshot() {
  return {
    path: window.location.pathname,
    search: window.location.search,
    hash: window.location.hash,
    state: window.history.state,
  }
}

export function RouterProvider({ children }) {
  const [location, setLocation] = useState(snapshot)

  useEffect(() => {
    // We restore scroll ourselves (App), so the browser's attempt can't race it.
    if ('scrollRestoration' in window.history) window.history.scrollRestoration = 'manual'
    const onPop = () => setLocation(snapshot())
    window.addEventListener('popstate', onPop)
    return () => window.removeEventListener('popstate', onPop)
  }, [])

  const navigate = useCallback((to) => {
    // Remember where the reader was, so Back lands them on the same card.
    window.history.replaceState({ ...window.history.state, scrollY: window.scrollY }, '')
    window.history.pushState({}, '', to)
    setLocation(snapshot())
  }, [])

  const value = useMemo(() => ({ ...location, navigate }), [location, navigate])
  return <RouterContext.Provider value={value}>{children}</RouterContext.Provider>
}

export function useRouter() {
  return useContext(RouterContext)
}

// An <a> that navigates in-app but still behaves like a link: middle-click,
// cmd-click and "copy link" all get the real URL. Takes `href` too, because
// Carbon components that render it via `as` pass the destination that way.
export const Link = forwardRef(function Link({ to, href, onClick, ...props }, ref) {
  const { navigate } = useRouter()
  const dest = to ?? href
  return (
    <a
      ref={ref}
      href={dest}
      onClick={(event) => {
        onClick?.(event)
        if (
          event.defaultPrevented ||
          event.button !== 0 ||
          event.metaKey ||
          event.ctrlKey ||
          event.shiftKey ||
          event.altKey
        ) {
          return
        }
        event.preventDefault()
        navigate(dest)
      }}
      {...props}
    />
  )
})
