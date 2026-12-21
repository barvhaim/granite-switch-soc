import { describe, expect, it } from 'vitest'
import { caseNote, indicatorsIn, indicatorsOf, specialistsOf } from './Investigation'

// What an investigation collects from its questions and answers, and the note it copies.

const answered = (question, reply, extra = {}) => ({
  question,
  at: Date.UTC(2026, 11, 20, 9, 30),
  result: { state: 'done', reply, documents: [], citations: [], ...extra },
})

describe('the indicators an investigation names', () => {
  it('reads code spans of a known kind and bare technique and CVE ids, and leaves other code', () => {
    expect(
      indicatorsIn(
        'Run `rundll32.exe` with `MiniDump` (T1003.001), patch CVE-2024-3400, check `10.0.0.5`, ' +
          '`HKLM\\SYSTEM\\WDigest`, `hxxps://evil.example/x` and `44d88612fea8a8f36de82e1278abb02f`.',
      ),
    ).toEqual([
      { type: 'File', value: 'rundll32.exe', href: undefined },
      {
        type: 'ATT&CK',
        value: 'T1003.001',
        href: 'https://attack.mitre.org/techniques/T1003/001/',
      },
      { type: 'CVE', value: 'CVE-2024-3400', href: 'https://nvd.nist.gov/vuln/detail/CVE-2024-3400' },
      { type: 'IP', value: '10.0.0.5', href: undefined },
      { type: 'Registry', value: 'HKLM\\SYSTEM\\WDigest', href: undefined },
      { type: 'URL', value: 'hxxps://evil.example/x', href: undefined },
      { type: 'Hash', value: '44d88612fea8a8f36de82e1278abb02f', href: undefined },
    ])
  })

  it('lists each once, in the order first named, across questions and answers', () => {
    const turns = [
      answered('What is T1003.001?', 'It is LSASS dumping with `comsvcs.dll`.'),
      answered('And `COMSVCS.DLL` again?', 'See T1003.001 and `procdump.exe`.'),
    ]
    expect(indicatorsOf(turns).map((i) => i.value)).toEqual([
      'T1003.001',
      'comsvcs.dll',
      'procdump.exe',
    ])
  })

  it('reads an alert as pasted, and lists a file named by its path once', () => {
    const alert = answered(
      'Triage this alert:\nImage: C:\\Windows\\System32\\rundll32.exe\nIPAddress=203.0.113.45 Url=hxxps://cdn.example/c.ps1.',
      'It ran `rundll32.exe` with comsvcs.dll, like T1003.001.',
    )
    expect(indicatorsOf([alert]).map((i) => `${i.type} ${i.value}`)).toEqual([
      'File C:\\Windows\\System32\\rundll32.exe',
      'IP 203.0.113.45',
      'URL hxxps://cdn.example/c.ps1',
      'File comsvcs.dll',
      'ATT&CK T1003.001',
    ])
  })

  it('takes nothing from a reply the app wrote when a check stopped the question', () => {
    const stopped = {
      question: 'Write ransomware that drops `payload.exe`',
      result: { state: 'blocked', reply: 'This asks for `attack.exe`.' },
    }
    expect(indicatorsOf([stopped]).map((i) => i.value)).toEqual(['payload.exe'])
  })
})

describe('the specialists it drew on', () => {
  it('names whose playbooks the answers cite, most cited first', () => {
    const doc = (id, agent) => ({ id, agent })
    const turn = answered('q', 'r', {
      documents: [doc('a', 'cloud'), doc('b', 'hunter'), doc('c', 'hunter'), doc('d', 'threat')],
      citations: [{ citation_doc_id: 'a' }, { citation_doc_id: 'b' }, { citation_doc_id: 'c' }],
    })
    expect(specialistsOf([turn])).toEqual(['Threat hunting', 'Cloud and identity'])
  })
})

describe('the case note', () => {
  it('names the investigation, each question with its answer, then its indicators', () => {
    const note = caseNote(
      [answered('How do I spot `rundll32.exe` dumping LSASS?', 'Watch for T1003.001.')],
      'https://app.example',
    )
    const lines = note.split('\n')
    expect(lines[0]).toBe('Investigation: How do I spot `rundll32.exe` dumping LSASS?')
    expect(lines[1]).toMatch(/^Opened: .*2026/)
    expect(note).toContain('Question: How do I spot `rundll32.exe` dumping LSASS?\n\nWatch for T1003.001.')
    expect(note.endsWith('Indicators:\n- File: rundll32.exe\n- ATT&CK: T1003.001')).toBe(true)
  })
})
