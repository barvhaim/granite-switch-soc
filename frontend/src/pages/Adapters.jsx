import { useStore } from '../lib/store.jsx'
import { Spinner, Token } from '../components/bits.jsx'
import { ExternalLink } from '../components/bits.jsx'

export default function Adapters() {
  const { catalog, config } = useStore()
  if (!catalog) return <Spinner label="Reading the checkpoint" />
  const groups = catalog.groups || {}
  const byGroup = {}
  for (const a of catalog.items) (byGroup[a.group] ||= []).push(a)
  const order = [...Object.keys(groups), 'other'].filter((g) => byGroup[g])
  const served = catalog.items.filter((a) => a.served).length
  return (
    <div className="catalog">
      <header className="page-head">
        <h1>Adapters</h1>
        <p className="page-head__line">
          {catalog.model_repo ? (
            <>
              <ExternalLink href={`https://huggingface.co/${catalog.model_repo}`}>{catalog.model_repo}</ExternalLink> embeds{' '}
              {served} adapters on Granite 4.1 8B. Each is switched on by its control token, and the aLoRAs share the
              base model’s cache, so several of them can judge one alert from one prefill.
            </>
          ) : (
            'No checkpoint is configured, so this is the catalog the portal expects.'
          )}
        </p>
        {catalog.error && <p className="banner banner--danger">{catalog.error}</p>}
      </header>
      {order.map((g) => (
        <section key={g} className="catalog__group">
          <h2>{groups[g] || 'Other'}</h2>
          <table className="catalog__table">
            <thead>
              <tr>
                <th scope="col">Control token</th>
                <th scope="col">What it does</th>
                <th scope="col">Where the portal uses it</th>
              </tr>
            </thead>
            <tbody>
              {byGroup[g].map((a) => (
                <tr key={a.name} className={a.served === false ? 'is-missing' : undefined}>
                  <td>
                    <Token name={a.name} />
                    {a.served === false && <span className="board__miss">not in this checkpoint</span>}
                  </td>
                  <td>{a.task}</td>
                  <td>{a.used_in.length ? a.used_in.join('; ') : <span className="tone-faint">Available, not used yet</span>}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </section>
      ))}
      {config && <p className="footnote">ATT&CK names are from version {config.attack_version}, the version the SOC adapters were trained on.</p>}
    </div>
  )
}
