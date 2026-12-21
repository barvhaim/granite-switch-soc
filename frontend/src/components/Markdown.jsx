import { CodeSnippet } from '@carbon/react'
import ReactMarkdown from 'react-markdown'
import remarkGfm from 'remark-gfm'
import { Decorator, remarkIds } from './Decorator'

// A playbook's Markdown, as its specialist wrote it. react-markdown renders no raw HTML, so a
// playbook (yours included) can't put script or markup on the page. Card ids become numbered
// links to the source each claim came from; one with no public URL (a private case
// reference) is dropped rather than shown as hex. A fenced block, usually a detection query,
// is what an analyst takes away, so it's a snippet with a copy button; an id or a file
// named inline is a decorator (Decorator.jsx).

const CARD_TAG = '[0-9a-f]{16}(?:-[a-z]+)?'
const CARD_REF = new RegExp(`[ \\t]*\\[(${CARD_TAG}(?:\\s*[,;]\\s*${CARD_TAG})*)\\]`, 'g')

// The Markdown with each citation as `[n](url)`, numbered in the order the sources first
// appear, and those sources in that order.
export function citeRefs(markdown, cardUrls = {}) {
  const sources = []
  const text = markdown.replace(CARD_REF, (_, ids) => {
    const urls = [
      ...new Set(
        ids
          .split(/\s*[,;]\s*/)
          .map((id) => cardUrls[id.slice(0, 16)])
          .filter(Boolean),
      ),
    ]
    for (const url of urls) if (!sources.includes(url)) sources.push(url)
    // A claim citing several sources reads them in order, 1 2 rather than 2 1.
    const links = urls
      .map((url) => sources.indexOf(url) + 1)
      .sort((a, b) => a - b)
      .map((n) => `[${n}](${sources[n - 1]})`)
    return links.length ? ` ${links.join(' ')}` : ''
  })
  return { text, sources }
}

// A fence's language as an analyst names it: the query languages are acronyms.
const ACRONYMS = new Set(['kql', 'spl', 'sql', 'yaml', 'json', 'xml', 'http', 'yara', 'eql', 'esql'])
export const langName = (lang) =>
  ACRONYMS.has(lang.toLowerCase()) ? lang.toUpperCase() : lang[0].toUpperCase() + lang.slice(1)

// A query or rule as the playbook wrote it, with its language and a copy button.
export function QueryBlock({ lang, text, rows = 14 }) {
  return (
    <div className="md-query">
      {lang && <span className="md-query__lang">{langName(lang)}</span>}
      <CodeSnippet type="multi" feedback="Copied" wrapText maxCollapsedNumberOfRows={rows}>
        {text}
      </CodeSnippet>
    </div>
  )
}

const isCitation = (children) => /^\d+$/.test(String(children))

function textOf(node) {
  if (!node) return ''
  if (node.type === 'text') return node.value
  return (node.children ?? []).map(textOf).join('')
}

function Query({ node }) {
  const code = node?.children?.[0]
  const lang = (code?.properties?.className ?? [])
    .map(String)
    .find((c) => c.startsWith('language-'))
    ?.slice(9)
  return <QueryBlock lang={lang} text={textOf(code).replace(/\n$/, '')} />
}

export default function Markdown({ text, cardUrls, className = 'prose md' }) {
  const { text: cited } = citeRefs(text ?? '', cardUrls)
  return (
    <div className={className}>
      <ReactMarkdown
        remarkPlugins={[remarkGfm, remarkIds]}
        components={{
          a: ({ href, children }) =>
            isCitation(children) ? (
              <sup className="md-cite">
                <a href={href} target="_blank" rel="noreferrer" title={href}>
                  {children}
                </a>
              </sup>
            ) : (
              <a href={href} target="_blank" rel="noreferrer">
                {children}
              </a>
            ),
          pre: ({ node }) => <Query node={node} />,
          // Only inline code reaches here; a fence is drawn whole by Query.
          code: ({ children }) => <Decorator value={String(children)} />,
          // A playbook's H1 is its title, which the page shows already; the rest step down
          // one level under the page's own heading.
          h1: () => null,
          h2: ({ children }) => <h2 className="md__h2">{children}</h2>,
          h3: ({ children }) => <h3 className="md__h3">{children}</h3>,
        }}
      >
        {cited}
      </ReactMarkdown>
    </div>
  )
}
