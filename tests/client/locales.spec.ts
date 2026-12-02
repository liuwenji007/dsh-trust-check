import { describe, expect, it } from 'vitest'
import { UI_en, UI_ru, UI_zh } from '../../src/client/locales.ts'
import { concernText } from '../../src/core/present.ts'
import type { RedLineCode } from '../../src/core/present.ts'
import { CAPABILITY_RULES } from '../../src/core/seams.ts'
import { EXPLAINED_RULES } from '../../src/client/TrustReport.tsx'

describe('rule tooltips', () => {
  it('explains every rule id the scanner can emit, in every language', () => {
    const ids = [...CAPABILITY_RULES.map(rule => rule.id), 'network.fetch', 'host-runtime.manifest']
    for (const id of ids) {
      expect(EXPLAINED_RULES.has(id), id).toBe(true)
      expect((UI_zh as Record<string, string>)[`rule.${id}`], id).toBeTruthy()
      expect((UI_en as Record<string, string>)[`rule.${id}`], id).toBeTruthy()
      expect((UI_ru as Record<string, string>)[`rule.${id}`], id).toBeTruthy()
    }
  })
})

const DECLARED: RedLineCode[] = ['install-script', 'core-tamper']
const DETECTED: RedLineCode[] = ['creds-network', 'plaintext-http', 'literal-ip']

describe('red-line concern wording', () => {
  it('keeps the CLI text identical to the Settings English text', () => {
    for (const code of [...DECLARED, ...DETECTED]) {
      expect(concernText({ code }), code).toBe(UI_en[`concern.${code}`])
    }
  })

  it('marks source-matched red lines as detected in code, and states declarations plainly', () => {
    for (const code of DETECTED) {
      expect(UI_zh[`concern.${code}`], code).toMatch(/^代码中检出：/)
      expect(UI_en[`concern.${code}`], code).toMatch(/^Detected in code: /)
    }
    for (const code of DECLARED) {
      expect(UI_zh[`concern.${code}`], code).not.toMatch(/代码中检出|可能|篡改/)
      expect(UI_en[`concern.${code}`], code).not.toMatch(/Detected in code|May |Tamper/)
    }
  })
})

/** Labels that stay in Latin script in the Russian dictionary. */
const LATIN_OK = new Set<string>([
  'destKind.loopback',
  'destKind.https-host',
  'destKind.http-host',
  'destKind.ip',
  'cap.shell',
  'cap.llm',
  'feedback.field.schema',
])

const placeholders = (text: string) => [...text.matchAll(/\{(\w+)\}/g)].map(m => m[1]).sort()

describe('Russian dictionary', () => {
  const keys = Object.keys(UI_zh) as (keyof typeof UI_zh)[]

  it('mirrors the zh key set in the same order', () => {
    expect(Object.keys(UI_ru)).toEqual(Object.keys(UI_zh))
  })

  it('translates every label, except the technical tokens that stay Latin', () => {
    for (const key of keys) {
      const text = UI_ru[key]
      expect(text.trim(), key).not.toBe('')
      expect(/[\u4e00-\u9fff]/.test(text), key).toBe(false)
      if (LATIN_OK.has(key)) continue
      expect(text, key).not.toBe(UI_en[key])
    }
  })

  it('keeps every placeholder of the zh template', () => {
    for (const key of keys) expect(placeholders(UI_ru[key]), key).toEqual(placeholders(UI_zh[key]))
  })

  it('states the Russian red lines the same way as the other dictionaries', () => {
    for (const code of DETECTED) expect(UI_ru[`concern.${code}`], code).toMatch(/^Найдено в коде: /)
    for (const code of DECLARED) {
      expect(UI_ru[`concern.${code}`], code).not.toMatch(/Найдено в коде|Может /)
    }
  })
})
