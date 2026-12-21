// @vitest-environment jsdom
import { expect, it } from 'vitest'
import { render } from '@testing-library/react'
import Markdown, { citeRefs } from './Markdown'

const URLS = {
  aaaaaaaaaaaaaaaa: 'https://example.org/a',
  bbbbbbbbbbbbbbbb: 'https://example.org/b',
}

it('numbers card ids by the order their sources first appear', () => {
  const { text, sources } = citeRefs(
    'One [bbbbbbbbbbbbbbbb-hunter]. Two [aaaaaaaaaaaaaaaa]. Three [bbbbbbbbbbbbbbbb].',
    URLS,
  )
  expect(sources).toEqual(['https://example.org/b', 'https://example.org/a'])
  expect(text).toBe(
    'One [1](https://example.org/b). Two [2](https://example.org/a). Three [1](https://example.org/b).',
  )
})

it('reads a claim’s several sources in order, and drops ids with no public URL', () => {
  const md = 'First [bbbbbbbbbbbbbbbb]. Both [aaaaaaaaaaaaaaaa, bbbbbbbbbbbbbbbb]. Private [cccccccccccccccc].'
  const { text } = citeRefs(md, URLS)
  expect(text).toBe(
    'First [1](https://example.org/b). Both [1](https://example.org/b) [2](https://example.org/a). Private.',
  )
})

it('renders a fenced query as a copyable snippet named by its language, and no raw HTML', () => {
  const md = '# Title\n\n## Detection ideas\n\n```kql\nSigninLogs | take 10\n```\n\n<script>alert(1)</script>\n'
  const { container } = render(<Markdown text={md} />)
  // The title is the page's own heading, so the Markdown's H1 is dropped.
  expect(container.querySelector('h1')).toBeNull()
  expect(container.querySelector('.md__h2').textContent).toBe('Detection ideas')
  expect(container.querySelector('.md-query__lang').textContent).toBe('KQL')
  expect(container.querySelector('.cds--snippet').textContent).toContain('SigninLogs | take 10')
  expect(container.querySelector('script')).toBeNull()
})

it('links each citation to its source in a new tab', () => {
  const { container } = render(<Markdown text="Claim [aaaaaaaaaaaaaaaa]." cardUrls={URLS} />)
  const link = container.querySelector('.md-cite a')
  expect(link.textContent).toBe('1')
  expect(link.getAttribute('href')).toBe('https://example.org/a')
  expect(link.getAttribute('target')).toBe('_blank')
})
