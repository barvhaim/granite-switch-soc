import { useEffect } from 'react'
import { Catalog, Chat, ListBoxes, ToolBox } from '@carbon/icons-react'
import { Link, RouterProvider, useRouter } from './lib/router.jsx'
import { StoreProvider, useStore } from './lib/store.jsx'
import Queue from './pages/Queue.jsx'
import Alert from './pages/Alert.jsx'
import Workbench from './pages/Workbench.jsx'
import Ask from './pages/Ask.jsx'
import Adapters from './pages/Adapters.jsx'

const NAV = [
  { to: '/', label: 'Queue', icon: ListBoxes, match: (p) => p === '/' || p.startsWith('/alerts') },
  { to: '/workbench', label: 'Workbench', icon: ToolBox, match: (p) => p.startsWith('/workbench') },
  { to: '/ask', label: 'Ask', icon: Chat, match: (p) => p.startsWith('/ask') },
  { to: '/adapters', label: 'Adapters', icon: Catalog, match: (p) => p.startsWith('/adapters') },
]

function ModelStatus() {
  const { config, configError, catalog } = useStore()
  if (configError) return <p className="rail__status is-off">The server didn’t answer.</p>
  if (!config) return null
  if (!config.model_enabled) return <p className="rail__status is-off">No model configured</p>
  const served = catalog?.items?.filter((a) => a.served).length
  return (
    <p className="rail__status">
      <span className="rail__lamp" aria-hidden="true" />
      <span>
        {config.model_repo.split('/').pop()}
        {served ? <span className="rail__sub">{served} adapters</span> : null}
      </span>
    </p>
  )
}

function Page() {
  const { path } = useRouter()
  const query = new URLSearchParams(window.location.search)
  useEffect(() => window.scrollTo(0, 0), [path])
  if (path.startsWith('/alerts/')) return <Alert id={decodeURIComponent(path.slice('/alerts/'.length))} />
  if (path.startsWith('/workbench')) return <Workbench name={path.split('/')[2] || ''} />
  if (path.startsWith('/ask')) return <Ask about={query.get('about') || ''} />
  if (path.startsWith('/adapters')) return <Adapters />
  if (path === '/') return <Queue />
  return (
    <p className="page-error">
      There’s no page here. <Link to="/">Go to the queue</Link>.
    </p>
  )
}

function Shell() {
  const { path } = useRouter()
  return (
    <div className="shell">
      <a className="skip" href="#main">
        Skip to content
      </a>
      <header className="rail">
        <Link to="/" className="rail__brand">
          <img src="/granite-cubes.svg" alt="" width="22" height="22" />
          <span>
            Granite Switch <b>SOC</b>
          </span>
        </Link>
        <nav aria-label="Portal">
          <ul>
            {NAV.map(({ to, label, icon: Icon, match }) => (
              <li key={to}>
                <Link to={to} aria-current={match(path) ? 'page' : undefined}>
                  <Icon size={18} />
                  <span>{label}</span>
                </Link>
              </li>
            ))}
          </ul>
        </nav>
        <ModelStatus />
      </header>
      <main id="main" className="main">
        <Page />
      </main>
    </div>
  )
}

export default function App() {
  return (
    <RouterProvider>
      <StoreProvider>
        <Shell />
      </StoreProvider>
    </RouterProvider>
  )
}
