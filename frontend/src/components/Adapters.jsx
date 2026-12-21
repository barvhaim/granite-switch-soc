import {
  DataTableSkeleton,
  InlineNotification,
  Table,
  TableBody,
  TableCell,
  TableContainer,
  TableHead,
  TableHeader,
  TableRow,
  Tag,
} from '@carbon/react'
import { Launch } from '@carbon/icons-react'
import { useStore } from '../lib/store'
import { adapterName, modelCard, modelLabel, plural } from '../lib/format'

// Every adapter built into the checkpoint, a table per family as IBM Security lists records:
// what each one judges or writes, where the portal switches it on, and whether this
// checkpoint has it. The list is the portal's; which ones the checkpoint has comes from its
// adapter index on the Hub.

export default function Adapters() {
  const { catalog, config } = useStore()
  const items = catalog?.items ?? []
  const groups = catalog?.groups ?? {}
  const byGroup = {}
  for (const a of items) (byGroup[a.group] ||= []).push(a)
  const order = [...Object.keys(groups), 'other'].filter((g) => byGroup[g])
  const served = items.filter((a) => a.served).length
  const repo = catalog?.model_repo || config?.model_repo

  return (
    <div className="workspace soc-adapters">
      <header className="page-head">
        <div className="page-head__text">
          <h1 className="page-head__title">Adapters</h1>
          <p className="page-head__lede">
            The adapters built into one Granite Switch checkpoint. A request switches one on by name, and the
            activated LoRAs share the base model’s cache, so several can judge the same alert from one prefill.
          </p>
        </div>
        {repo && (
          <dl className="page-head__facts">
            <div>
              <dt>Model</dt>
              <dd>
                <a href={modelCard(repo)} target="_blank" rel="noreferrer">
                  {modelLabel(repo)} <Launch size={12} aria-label="opens in a new tab" />
                </a>
              </dd>
            </div>
            {served > 0 && (
              <div>
                <dt>In this checkpoint</dt>
                <dd>{plural(served, 'adapter', 'adapters')}</dd>
              </div>
            )}
            {config?.attack_version && (
              <div>
                <dt>ATT&CK names</dt>
                <dd>Version {config.attack_version}</dd>
              </div>
            )}
          </dl>
        )}
      </header>

      {catalog?.error && (
        <InlineNotification
          kind="warning"
          lowContrast
          hideCloseButton
          title="Couldn’t read the checkpoint"
          subtitle={`${catalog.error} The list below is the one the portal expects.`}
        />
      )}
      {!catalog && <DataTableSkeleton columnCount={4} rowCount={8} showHeader={false} />}

      <div className="soc-adapters__groups">
        {order.map((g) => (
          <TableContainer key={g} title={groups[g] || 'Other'} description={plural(byGroup[g].length, 'adapter', 'adapters')}>
            <Table size="lg" aria-label={`${groups[g] || 'Other'} adapters`}>
              <TableHead>
                <TableRow>
                  <TableHeader>Adapter</TableHeader>
                  <TableHeader>What it does</TableHeader>
                  <TableHeader>Where the portal uses it</TableHeader>
                  <TableHeader>Checkpoint</TableHeader>
                </TableRow>
              </TableHead>
              <TableBody>
                {byGroup[g].map((a) => (
                  <TableRow key={a.name} className="index__row">
                    <TableCell className="index__cell soc-adapters__name">
                      <span className="index__link">{adapterName(a.name)}</span>
                      <code className="index__sections">{a.name}</code>
                    </TableCell>
                    <TableCell className="soc-adapters__task">{a.task}</TableCell>
                    <TableCell className="soc-adapters__used">
                      {a.used_in.length ? a.used_in.join('; ') : <span className="queue__quiet">Built in, not used here yet</span>}
                    </TableCell>
                    <TableCell>
                      {a.served == null ? (
                        <Tag type="gray" size="sm">
                          Unknown
                        </Tag>
                      ) : a.served ? (
                        <Tag type="green" size="sm">
                          Built in
                        </Tag>
                      ) : (
                        <Tag type="warm-gray" size="sm">
                          Missing
                        </Tag>
                      )}
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          </TableContainer>
        ))}
      </div>
    </div>
  )
}
