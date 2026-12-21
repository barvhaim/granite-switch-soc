import { describe, expect, it } from 'vitest'
import { SAMPLE_ALERTS, alertOf, asAlert, looksLikeAlert, titleOf } from './alert'

describe('an alert to triage', () => {
  it('tells a pasted alert or log from a question', () => {
    expect(looksLikeAlert('How do I spot LSASS dumping?')).toBe(false)
    expect(looksLikeAlert('Which of these is worse?\nA or B')).toBe(false)
    expect(looksLikeAlert('{"EventID": 1, "Image": "rundll32.exe"}')).toBe(true)
    expect(looksLikeAlert('<Event><System/></Event>')).toBe(true)
    expect(looksLikeAlert('Sysmon Event ID 1\nImage: rundll32.exe')).toBe(true)
    expect(looksLikeAlert(asAlert('Sysmon Event ID 1\nImage: x'))).toBe(false)
  })

  it('is named by its first line, and shown whole', () => {
    const q = asAlert('  Sysmon Event ID 1, process creation\nImage: rundll32.exe  ')
    expect(q).toBe('Triage this alert:\nSysmon Event ID 1, process creation\nImage: rundll32.exe')
    expect(alertOf(q)).toEqual({
      name: 'Sysmon Event ID 1, process creation',
      body: 'Sysmon Event ID 1, process creation\nImage: rundll32.exe',
    })
    expect(titleOf(q)).toBe('Alert: Sysmon Event ID 1, process creation')
    expect(titleOf('How do I spot LSASS dumping?')).toBe('How do I spot LSASS dumping?')
    expect(alertOf('How do I spot LSASS dumping?')).toBeNull()
  })

  it('ships samples that read as alerts and use no real addresses', () => {
    for (const { text } of SAMPLE_ALERTS) {
      expect(looksLikeAlert(text)).toBe(true)
      for (const ip of text.match(/\b(?:\d{1,3}\.){3}\d{1,3}\b/g) ?? []) {
        expect(ip).toMatch(/^(?:192\.0\.2|198\.51\.100|203\.0\.113)\./)
      }
      for (const host of text.match(/\b[\w-]+\.(?:com|net|org|io)\b/g) ?? []) {
        expect(host).toBe('')
      }
    }
  })
})
