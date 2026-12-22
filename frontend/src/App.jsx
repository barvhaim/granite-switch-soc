import { createContext, useCallback, useContext, useEffect, useMemo, useState } from 'react'
import {
  Header,
  HeaderContainer,
  HeaderGlobalAction,
  HeaderGlobalBar,
  HeaderMenuButton,
  HeaderName,
  SideNav,
  SideNavItems,
  SideNavLink,
  SkipToContent,
  Theme,
} from '@carbon/react'
import { Book, Chat, DataConnected, ListBoxes, LogoGithub, Model, ToolBox } from '@carbon/icons-react'
import Adapters from './components/Adapters'
import AlertPage from './components/AlertPage'
import Ask from './components/Ask'
import GraniteCube from './components/GraniteCube'
import PlaybookPage from './components/PlaybookPage'
import Playbooks from './components/Playbooks'
import Queue from './components/Queue'
import Soar from './components/Soar'
import Workbench from './components/Workbench'
import { Link, RouterProvider, useRouter } from './lib/router'
import { StoreProvider, useStore } from './lib/store'
import { modelCard, modelLabel } from './lib/format'

// IBM Security's shell, as granite-switch-for-security has it: Carbon's Gray 100, a header
// across the top and a rail of the views down the left, the work filling the rest. The queue
// is the portal's home; an alert opens its triage; Investigate asks the playbooks; the
// workbench runs one adapter at a time; SOAR is a mock one acting on each triage; Adapters
// lists what the checkpoint has.
function route(path) {
  if (path === '/' || path === '') return { view: 'queue' }
  if (path.startsWith('/alerts/')) return { view: 'alert', id: decodeURIComponent(path.slice('/alerts/'.length)) }
  if (path === '/investigate' || path === '/ask') return { view: 'ask' }
  if (path === '/workbench' || path.startsWith('/workbench/')) return { view: 'workbench', id: path.split('/')[2] || '' }
  if (path === '/playbooks' || path === '/playbooks/') return { view: 'playbooks' }
  if (path.startsWith('/playbooks/')) return { view: 'playbook', id: decodeURIComponent(path.slice('/playbooks/'.length)) }
  if (path === '/adapters') return { view: 'adapters' }
  if (path === '/soar' || path === '/soar/') return { view: 'soar', id: '' }
  if (path.startsWith('/soar/')) return { view: 'soar', id: decodeURIComponent(path.slice('/soar/'.length)) }
  return { view: 'missing' }
}

const TITLES = {
  queue: 'Alert queue',
  alert: 'Alert',
  ask: 'Investigate',
  workbench: 'Workbench',
  playbooks: 'Playbooks',
  playbook: 'Playbook',
  adapters: 'Adapters',
  soar: 'SOAR',
  missing: 'Not found',
}

function Footer({ config }) {
  return (
    <footer className="app-foot">
      <p>
        Built on Granite Switch, where adapters compose into one model. Pick your own in the{' '}
        <a href={config?.hub_url} target="_blank" rel="noreferrer">
          Switch Adapters Hub
        </a>
        .
      </p>
      <p>
        The alerts are sample data for a fictional organization. The playbooks were written by AI security specialists
        from the public research each one cites. Both the playbooks and the adapters can be wrong; check a finding
        against its evidence before you act on it.
        {config?.model_repo && (
          <>
            {' '}
            Model:{' '}
            <a href={modelCard(config.model_repo)} target="_blank" rel="noreferrer">
              {modelLabel(config.model_repo)}
            </a>
            . Build {config.build_sha}.
          </>
        )}
      </p>
    </footer>
  )
}

// The header's mark is the logo, live: while the model works anywhere in the portal, on a
// triage, a tool or a question, its small cube takes the adapter switched on and breathes,
// glowing in the call's colour, blue for an adapter and orange for the base model. At rest it
// is the logo as drawn. The state reaches the mark by context, so a step's update re-renders
// the mark alone: HeaderContainer renders its `render` function as a component, so that
// function has to stay the same from render to render.
const ModelState = createContext({ at: null, busy: false })

function BrandMark() {
  const model = useContext(ModelState)
  const kind = model.at === 'base' ? 'base' : model.at ? 'adapter' : 'rest'
  return (
    <span className="app-brand__mark" data-call={kind} data-busy={model.busy || undefined}>
      <GraniteCube on={kind === 'base' ? null : (model.at ?? 'logo')} busy={model.busy} />
    </span>
  )
}

const NAV = [
  { to: '/', label: 'Queue', icon: ListBoxes, views: ['queue', 'alert'] },
  { to: '/investigate', label: 'Investigate', icon: Chat, views: ['ask'] },
  { to: '/workbench', label: 'Workbench', icon: ToolBox, views: ['workbench'] },
  { to: '/playbooks', label: 'Playbooks', icon: Book, views: ['playbooks', 'playbook'] },
  { to: '/soar', label: 'SOAR', icon: DataConnected, views: ['soar'] },
  { to: '/adapters', label: 'Adapters', icon: Model, views: ['adapters'] },
]

function Shell() {
  const { path, search } = useRouter()
  const { config, triageModel, tool } = useStore()
  const [askModel, setAskModel] = useState({ at: null, busy: false })
  const current = route(path)
  useEffect(() => {
    document.title = `${TITLES[current.view]} · Granite Switch for the SOC`
  }, [current.view])
  useEffect(() => {
    window.scrollTo(0, 0)
  }, [path])

  // Whichever is working: a question, a tool, or a triage.
  const model = askModel.busy ? askModel : tool.busy ? tool : triageModel.busy ? triageModel : askModel

  // Asked from an alert: /investigate?about=ALR-24071, with &q= for a question to send.
  const request = useMemo(() => {
    if (current.view !== 'ask') return null
    const query = new URLSearchParams(search)
    const about = query.get('about')
    return about ? { about, q: query.get('q') || '', key: search } : null
  }, [current.view, search])

  const header = useCallback(
    ({ isSideNavExpanded, onClickSideNavExpand }) => (
      <Header aria-label="Granite Switch for the SOC">
        <SkipToContent />
        <HeaderMenuButton
          aria-label={isSideNavExpanded ? 'Close the views' : 'Open the views'}
          onClick={onClickSideNavExpand}
          isActive={isSideNavExpanded}
          aria-expanded={isSideNavExpanded}
        />
        <HeaderName href="/" prefix="" className="app-brand">
          <BrandMark />
          <span className="app-brand__ibm">IBM</span>
          <span className="app-brand__name">Granite Switch</span>
          <span className="app-brand__for">for the SOC</span>
        </HeaderName>
        {config?.model_repo && (
          <span className="app-brand__model">
            {modelLabel(config.model_repo).replace(/^Granite Switch\s*/, '') || 'Granite Switch'}
          </span>
        )}
        {config?.github_url && (
          <HeaderGlobalBar>
            <HeaderGlobalAction
              aria-label="The code on GitHub"
              tooltipAlignment="end"
              onClick={() => window.open(config.github_url, '_blank', 'noopener,noreferrer')}
            >
              <LogoGithub size={20} />
            </HeaderGlobalAction>
          </HeaderGlobalBar>
        )}
        <SideNav aria-label="Views" expanded={isSideNavExpanded} isRail onOverlayClick={onClickSideNavExpand}>
          <SideNavItems>
            {NAV.map(({ to, label, icon, views }) => (
              <SideNavLink key={to} as={Link} to={to} renderIcon={icon} isActive={views.includes(current.view)}>
                {label}
              </SideNavLink>
            ))}
          </SideNavItems>
        </SideNav>
      </Header>
    ),
    [config, current.view],
  )

  return (
    <Theme theme="g100" className="app">
      <ModelState.Provider value={model}>
        <HeaderContainer render={header} />
      </ModelState.Provider>
      <main className="app-main" id="main-content">
        {/* Investigate stays mounted on the other views, so a conversation, or an answer still
            coming, is there on the way back. */}
        <div className="app-view" hidden={current.view !== 'ask'}>
          <Ask config={config} onModel={setAskModel} request={request} />
        </div>
        {current.view === 'queue' && <Queue />}
        {current.view === 'alert' && (
          <div className="app-view">
            <AlertPage id={current.id} />
          </div>
        )}
        {current.view === 'workbench' && (
          <div className="app-view">
            <Workbench name={current.id} />
          </div>
        )}
        {current.view === 'playbooks' && <Playbooks config={config} />}
        {current.view === 'playbook' && <PlaybookPage id={current.id} />}
        {current.view === 'adapters' && <Adapters />}
        {current.view === 'soar' && <Soar id={current.id} />}
        {current.view === 'missing' && (
          <div className="workspace">
            <header className="page-head">
              <div className="page-head__text">
                <h1 className="page-head__title">Nothing here</h1>
                <p className="page-head__lede">
                  This address isn’t a page. <Link to="/">Open the queue</Link> or{' '}
                  <Link to="/investigate">ask the playbooks</Link>.
                </p>
              </div>
            </header>
          </div>
        )}
        {/* Not under a view with a composer, where the field is the page's last word. */}
        {!['ask', 'alert'].includes(current.view) && <Footer config={config} />}
      </main>
    </Theme>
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
