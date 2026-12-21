import { AILabel, AILabelActions, AILabelContent, Button } from '@carbon/react'
import { Launch } from '@carbon/icons-react'
import { Link } from '../lib/router'

// Carbon for AI, as Try it uses it: anything a model wrote or decided carries
// an AI label, and the label opens what produced it. The popover follows
// Carbon's explainability template: what this is, the details behind it,
// where to read more, and one action. Words a person typed, and replies the
// hub sends on its own, carry neither the label nor the light.

export { modelCard } from '../lib/format'

// A function rather than a component: a Tag only takes an AILabel element
// itself as its decorator, so this has to return one.
export function aiExplained({
  key,
  title,
  children,
  details = [],
  links = [],
  action,
  label = 'What produced this',
  size = 'xs',
  kind = 'default',
}) {
  return (
    <AILabel
      key={key}
      size={size}
      kind={kind}
      autoAlign
      aria-label={label}
      className="ai-explained"
    >
      <AILabelContent>
        <div className="ai-explained__body">
          <p className="ai-explained__kicker">AI explained</p>
          <p className="ai-explained__title">{title}</p>
          <p className="ai-explained__text">{children}</p>
          {details.length > 0 && (
            <dl className="ai-explained__details">
              {details.map(([term, value]) => (
                <div key={term}>
                  <dt>{term}</dt>
                  <dd>{value}</dd>
                </div>
              ))}
            </dl>
          )}
          {links.length > 0 && (
            <ul className="ai-explained__links">
              {links.map((link) => (
                <li key={link.label}>
                  {link.to ? (
                    <Link className="cds--link" to={link.to}>
                      {link.label}
                    </Link>
                  ) : (
                    <a className="cds--link" href={link.href} target="_blank" rel="noreferrer">
                      {link.label}
                      <Launch size={12} aria-hidden="true" />
                    </a>
                  )}
                </li>
              ))}
            </ul>
          )}
        </div>
        {action && (
          <AILabelActions>
            <Button kind="primary" size="sm" onClick={action.onClick}>
              {action.label}
            </Button>
          </AILabelActions>
        )}
      </AILabelContent>
    </AILabel>
  )
}

// The container for model output: Carbon's AI presence (the aura and the lit
// edge), with who produced it and the label in its head.
export function AiSurface({ who, explain, className = '', children }) {
  return (
    <div className={`ai-surface ${className}`.trim()}>
      <div className="ai-surface__head">
        <span className="ai-surface__who">{who}</span>
        {explain}
      </div>
      {children}
    </div>
  )
}
