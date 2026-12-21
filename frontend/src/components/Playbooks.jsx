import { useEffect, useMemo, useState } from 'react'
import {
  Checkbox,
  DataTableSkeleton,
  InlineNotification,
  Table,
  TableBody,
  TableCell,
  TableContainer,
  TableHead,
  TableHeader,
  TableRow,
  TableToolbar,
  TableToolbarContent,
  TableToolbarSearch,
} from '@carbon/react'
import { listPlaybooks } from '../api/client'
import { ConfidenceTag } from './Evidence'
import { Link } from '../lib/router'
import { agentName, plural } from '../lib/format'

// Every playbook the assistant answers from, as IBM Security lists records: filters down the
// left, and a data table with its search in the toolbar. The search is the same BM25 that
// retrieval starts from, so a playbook it finds is one a question with those words can reach.

const CONFIDENCE = ['high', 'medium', 'low', 'unrated']
const SHOWN = 150

export function useDebounced(value, delay = 250) {
  const [settled, setSettled] = useState(value)
  useEffect(() => {
    const timer = setTimeout(() => setSettled(value), delay)
    return () => clearTimeout(timer)
  }, [value, delay])
  return settled
}

export function Facet({ legend, options, counts, chosen, onToggle, label }) {
  return (
    <fieldset className="facet-list">
      <legend className="facet-list__legend">{legend}</legend>
      <div className="facet-list__checks">
        {options.map((value) => (
          <div key={value} className="facet-list__option">
            <Checkbox
              id={`${legend}-${value}`}
              labelText={label(value)}
              checked={chosen.includes(value)}
              onChange={() => onToggle(value)}
            />
            <span className="facet-list__count">{counts[value] ?? 0}</span>
          </div>
        ))}
      </div>
    </fieldset>
  )
}

export const tally = (items, key) =>
  items.reduce((acc, p) => ({ ...acc, [p[key]]: (acc[p[key]] ?? 0) + 1 }), {})

export default function Playbooks({ config }) {
  const [query, setQuery] = useState('')
  // A specialist picked on the start page opens its list: /playbooks?agent=hunter.
  const [agents, setAgents] = useState(() => {
    const agent = new URLSearchParams(window.location.search).get('agent')
    return agent ? [agent] : []
  })
  const [levels, setLevels] = useState([])
  const [data, setData] = useState(null)
  const [error, setError] = useState(null)
  const q = useDebounced(query)

  useEffect(() => {
    let live = true
    setError(null)
    listPlaybooks({ q }).then(
      (d) => live && setData(d),
      (e) => live && setError(e.message),
    )
    return () => {
      live = false
    }
  }, [q])

  const toggle = (list, set) => (value) =>
    set(list.includes(value) ? list.filter((v) => v !== value) : [...list, value])
  const all = data?.items ?? []
  const items = useMemo(
    () =>
      all.filter(
        (p) =>
          (!agents.length || agents.includes(p.agent)) &&
          (!levels.length || levels.includes(p.confidence)),
      ),
    [all, agents, levels],
  )
  const agentOptions = Object.keys(config?.corpus?.agents ?? {})
  const levelOptions = CONFIDENCE.filter((c) => config?.corpus?.confidence?.[c])

  return (
    <div className="workspace playbooks">
      <header className="page-head">
        <div className="page-head__text">
          <h1 className="page-head__title">Playbooks</h1>
          <p className="page-head__lede">
            The investigation playbooks the assistant answers from, written by AI security
            specialists from published research. Each rates its own confidence by how many
            sources back its claims, and links them.
          </p>
        </div>
      </header>
      <div className="playbooks__layout">
        <aside className="playbooks__facets" aria-label="Filters">
          <Facet
            legend="Specialist"
            options={agentOptions}
            counts={tally(all, 'agent')}
            chosen={agents}
            onToggle={toggle(agents, setAgents)}
            label={agentName}
          />
          <Facet
            legend="Confidence"
            options={levelOptions}
            counts={tally(all, 'confidence')}
            chosen={levels}
            onToggle={toggle(levels, setLevels)}
            label={(c) => c[0].toUpperCase() + c.slice(1)}
          />
        </aside>
        <section className="playbooks__main" aria-label="Playbooks">
          {error && (
            <InlineNotification
              kind="error"
              lowContrast
              title="The playbooks didn’t load"
              subtitle={`${error}. Reload the page to try again.`}
            />
          )}
          {!data && !error && <DataTableSkeleton columnCount={4} rowCount={10} showHeader={false} />}
          {data && (
            <TableContainer
              title={
                items.length === 0
                  ? 'No playbook matches'
                  : `${plural(items.length, 'playbook', 'playbooks')}${q.trim() ? ', best match first' : ''}`
              }
              description={
                items.length === 0
                  ? 'Try fewer words or clear a filter.'
                  : items.length > SHOWN
                    ? `The first ${SHOWN} are shown. Search or filter to reach the rest.`
                    : undefined
              }
            >
              <TableToolbar aria-label="Search">
                <TableToolbarContent>
                  <TableToolbarSearch
                    persistent
                    labelText="Search the playbooks"
                    placeholder="Search by technique, tool, log source or CVE"
                    value={query}
                    onChange={(event) => setQuery(event?.target?.value ?? '')}
                  />
                </TableToolbarContent>
              </TableToolbar>
              {items.length > 0 && (
                <Table size="lg" aria-label="Playbooks">
                  <TableHead>
                    <TableRow>
                      <TableHeader>Playbook</TableHeader>
                      <TableHeader>Specialist</TableHeader>
                      <TableHeader>Confidence</TableHeader>
                      <TableHeader>Updated</TableHeader>
                    </TableRow>
                  </TableHead>
                  <TableBody>
                    {items.slice(0, SHOWN).map((p) => (
                      <TableRow key={p.id} className="index__row">
                        <TableCell className="index__cell">
                          <Link to={`/playbooks/${p.id}`} className="index__link">
                            {p.title}
                          </Link>
                          <span className="index__sections">{p.sections.join(', ')}</span>
                        </TableCell>
                        <TableCell className="index__agent">{agentName(p.agent)}</TableCell>
                        <TableCell>
                          <ConfidenceTag confidence={p.confidence} />
                        </TableCell>
                        <TableCell className="index__updated">{p.updated ?? ''}</TableCell>
                      </TableRow>
                    ))}
                  </TableBody>
                </Table>
              )}
            </TableContainer>
          )}
        </section>
      </div>
    </div>
  )
}
