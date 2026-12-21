// IBM Security's data decorator: a value an analyst looks up, shown as what it is (its type)
// and the value itself, in the product's chip. A technique links to MITRE ATT&CK and a CVE
// to the NVD, so the answer's ids open where an analyst would look them up. A file, a key, an
// address, a hash or a URL stays code, its type on hover: labelled in every sentence that names
// one, an answer reads as a form. Anything else marked as code stays code.

const FILE_EXT = 'exe|dll|sys|ps1|psm1|bat|cmd|vbs|js|hta|msi|lnk|scr|so|dylib|sh|py|jar|dmp|evtx'

const KINDS = [
  {
    type: 'ATT&CK',
    test: /^T\d{4}(?:\.\d{3})?$/,
    href: (v) => `https://attack.mitre.org/techniques/${v.replace('.', '/')}/`,
  },
  {
    type: 'CVE',
    test: /^CVE-\d{4}-\d{4,}$/i,
    href: (v) => `https://nvd.nist.gov/vuln/detail/${v.toUpperCase()}`,
  },
  { type: 'Registry', test: /^(?:HKLM|HKCU|HKU|HKCR|HKEY_[A-Z_]+)\\/i },
  { type: 'IP', test: /^(?:\d{1,3}\.){3}\d{1,3}(?:\/\d{1,2})?$/ },
  { type: 'Hash', test: /^(?:[a-f0-9]{32}|[a-f0-9]{40}|[a-f0-9]{64})$/i },
  // A URL an attacker uses stays text: an answer never makes it one click from being opened.
  { type: 'URL', test: /^(?:hxxps?|https?):\/\/\S+$/i },
  { type: 'File', test: new RegExp(`^[\\w.-]+\\.(?:${FILE_EXT})$`, 'i') },
  // A full path, as an alert names one: a drive, a share, an environment variable or root.
  { type: 'File', test: new RegExp(`^(?:[a-z]:\\\\|\\\\\\\\|%\\w+%\\\\|/)[^\\s"'*?<>|]*\\.(?:${FILE_EXT})$`, 'i') },
]

export const kindOf = (value) => KINDS.find((k) => k.test.test(value.trim()))

export function Decorator({ value }) {
  const kind = kindOf(value)
  const href = kind?.href?.(value.trim())
  if (!href) return <code title={kind?.type}>{value}</code>
  return (
    <a className="decorator decorator--link" href={href} target="_blank" rel="noreferrer">
      <span className="decorator__type">{kind.type}</span>
      <span className="decorator__value">{value.trim()}</span>
    </a>
  )
}

// Ids an analyst would look up, found in running text without backticks.
export const BARE_ID = /\b(T\d{4}(?:\.\d{3})?|CVE-\d{4}-\d{4,})\b/g

// A line of plain text with its `code` spans and bare ids as decorators. The model sometimes
// marks a name or a value as code despite being asked for prose, and a cited sentence keeps
// the playbook's own.
export function decorate(text, key = '') {
  const out = []
  text.split(/`([^`\n]+)`/).forEach((part, i) => {
    if (i % 2) {
      out.push(<Decorator key={`${key}c${i}`} value={part} />)
      return
    }
    part.split(BARE_ID).forEach((bit, j) => {
      if (j % 2) out.push(<Decorator key={`${key}i${i}-${j}`} value={bit} />)
      else if (bit) out.push(bit)
    })
  })
  return out.length === 1 && typeof out[0] === 'string' ? out[0] : out
}

// remark: a bare id in a playbook's text becomes inline code, which the page decorates.
// Links and code are left as written.
export function remarkIds() {
  const walk = (node) => {
    if (!node.children || node.type === 'link' || node.type === 'inlineCode') return
    node.children = node.children.flatMap((child) => {
      if (child.type !== 'text') {
        walk(child)
        return [child]
      }
      const parts = child.value.split(BARE_ID)
      if (parts.length === 1) return [child]
      return parts
        .map((value, i) => (i % 2 ? { type: 'inlineCode', value } : { type: 'text', value }))
        .filter((n) => n.value)
    })
  }
  return walk
}
