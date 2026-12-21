import { describe, expect, it } from 'vitest'
import { leadOf, listOf, nextSteps, playbooksOf, sectionsOf, workOf } from './playbook'

describe('reading a playbook for what to do', () => {
  it('splits sections, and leaves a heading inside a fence alone', () => {
    const body = '# T\n\n## A\none\n```bash\n## not a section\n```\n## B\ntwo'
    expect(sectionsOf(body).map((s) => s.title)).toEqual(['A', 'B'])
  })

  it('reads items, their nested points and their continuation lines, and skips code', () => {
    const body = [
      '1. **Collect dumps** from the host [0123456789abcdef].',
      '   kept as a continuation',
      '   - note the timestamp',
      '   - save the original',
      '   ```bash',
      '   - not a point',
      '   ```',
      '2. See the [vendor note](https://example.org/x).',
    ].join('\n')
    expect(listOf(body)).toEqual([
      {
        title: null,
        items: [
          {
            text: '**Collect dumps** from the host. kept as a continuation',
            points: ['note the timestamp', 'save the original'],
            numbered: true,
          },
          { text: 'See the vendor note.', points: [], numbered: true },
        ],
        ordered: true,
      },
    ])
  })

  it('names each group by its phase, or by what the section title adds', () => {
    const body = [
      '## Investigation path',
      '### 1. Crash dump collection',
      '1. Collect dumps.',
      '### 2. **Timeline**',
      '1. Rebuild the timeline.',
      '## Investigation path B: suspected dump on a real host',
      '- Image memory.',
      '## Response checks',
      '- Rotate the keys.',
      '## Pitfalls',
      '- Deleting the file doesn’t remove the secret.',
      '## Detection ideas',
      '```kql',
      'SigninLogs',
      '```',
      '## Sources',
      '- 0123456789abcdef: https://example.org/a',
    ].join('\n')
    const work = workOf(body)
    expect(work.steps.map((g) => [g.title, g.ordered, g.items.length])).toEqual([
      ['Crash dump collection', true, 1],
      ['Timeline', true, 1],
      ['Path B: suspected dump on a real host', false, 1],
      ['Respond', false, 1],
    ])
    expect(work.pitfalls.map((p) => p.text)).toEqual(['Deleting the file doesn’t remove the secret.'])
    expect(work.queries).toEqual([{ lang: 'kql', text: 'SigninLogs', section: 'Detection ideas' }])
  })

  it('reads a step as its lead and the rest', () => {
    expect(leadOf('**Pull the sign-ins.** Filter `SigninLogs`.')).toEqual({ lead: 'Pull the sign-ins', rest: 'Filter `SigninLogs`.' })
    expect(leadOf('**Look for behavioural signs:**')).toEqual({ lead: 'Look for behavioural signs', rest: '' })
    expect(leadOf('Search public code for the settings file. Repeat for each assistant.')).toEqual({
      lead: 'Search public code for the settings file',
      rest: 'Repeat for each assistant.',
    })
    expect(leadOf('Rotate the keys.')).toEqual({ lead: 'Rotate the keys', rest: '' })
  })

  it('makes each phase one step, its items the points, and the response checks after', () => {
    const body = [
      '## Investigation path',
      '### Step 1: Confirm abuse from billing data',
      '- Daily charges over 10x baseline',
      '- Compare with known workloads',
      '### Step 2: Find the calls in audit logs',
      '- `InvokeModel`',
      '## Response checks',
      '- **Revoke the keys.** All of them.',
    ].join('\n')
    expect(nextSteps(workOf(body))).toEqual([
      { lead: 'Confirm abuse from billing data', rest: '', points: ['Daily charges over 10x baseline', 'Compare with known workloads'] },
      { lead: 'Find the calls in audit logs', rest: '', points: ['`InvokeModel`'] },
      { lead: 'Revoke the keys', rest: 'All of them.', points: [] },
    ])
  })
})

describe('the playbooks an answer leans on', () => {
  const doc = (n, playbook) => ({ id: `${playbook}#s${n}`, n, playbook, title: playbook, confidence: 'medium' })
  const docs = [doc(1, 'a'), doc(2, 'b'), doc(3, 'b'), doc(4, 'c')]

  it('puts the most cited first, and leaves out the ones never cited', () => {
    const cites = [{ citation_doc_id: 'a#s1' }, { citation_doc_id: 'b#s2' }, { citation_doc_id: 'b#s3' }]
    expect(playbooksOf(docs, cites).map((b) => [b.id, b.cites, b.docs.length])).toEqual([
      ['b', 2, 2],
      ['a', 1, 1],
    ])
  })

  it('with nothing cited, takes every playbook the search found, in its order', () => {
    expect(playbooksOf(docs, []).map((b) => b.id)).toEqual(['a', 'b', 'c'])
  })
})
