import jsTokens from 'js-tokens'
import { CORE_SCHEMA, load as loadYaml } from 'js-yaml'
import { blankComments, isCodeFile } from './strip-comments.ts'

interface Token {
  value: string
  type: string
  start: number
}

const IP_LITERAL = /(['"`])((?:\d{1,3}\.){3}\d{1,3})\1/
const IPV4 = /['"`]((\d{1,3}\.){3}\d{1,3})(?:\/[^'"`]*)?['"`]/g
const BLOCKLIST_METHODS = new Set(['addAddress', 'addRange', 'addSubnet'])
const ROUTE_FLAGS = new Set(['-4', '-6', '-j', '-json', '-o', '-oneline'])
const IP_COMMANDS = new Set(['ip', '/bin/ip', '/sbin/ip', '/usr/bin/ip', '/usr/sbin/ip'])

function literal(token: Token | undefined): string | undefined {
  if (token === undefined) return undefined
  if (token.type !== 'StringLiteral' && token.type !== 'NoSubstitutionTemplate') return undefined
  return token.value.slice(1, -1)
}

function isIdentifier(token: Token | undefined): token is Token {
  return token?.type === 'IdentifierName'
}

function record(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
}

function own(value: unknown, key: string): unknown {
  return record(value) && Object.hasOwn(value, key) ? value[key] : undefined
}

function collectPolicyIps(text: string, offset: number, exempt: Set<number>): void {
  if (!/\bips\b/.test(text) || !/\b(?:deny|ask)\b/.test(text) || !/\bnetwork\b/.test(text)) return

  let prefix = '__dsh_policy_ip_'
  while (text.includes(prefix)) prefix += '_'

  const positions: number[] = []
  const marked = text.replace(IPV4, (match: string, ip: string, _octet: string, index: number) => {
    if (!IP_LITERAL.test(match)) return match
    const marker = `${prefix}${positions.length}__`
    positions.push(offset + index)
    return match[0] + marker + match[match.length - 1]
  })
  if (positions.length === 0) return

  try {
    const doc = loadYaml(marked, { schema: CORE_SCHEMA, onWarning() {} })
    for (const policy of [doc, own(doc, 'permissions')]) {
      for (const action of ['deny', 'ask']) {
        const rules = own(policy, action)
        if (!Array.isArray(rules)) continue
        for (const rule of rules) {
          const ips = own(own(rule, 'network'), 'ips')
          if (!Array.isArray(ips)) continue
          for (const ip of ips) {
            if (typeof ip !== 'string' || !ip.startsWith(prefix)) continue
            const suffix = ip.slice(prefix.length)
            if (!/^\d+__$/.test(suffix)) continue
            const position = positions[Number(suffix.slice(0, -2))]
            if (position !== undefined) exempt.add(position)
          }
        }
      }
    }
  } catch {
    // Unparseable policy documents retain their original findings.
  }
}

export function collectNonEgressLiterals(content: string, file: string): ReadonlySet<number> {
  const exempt = new Set<number>()
  if (/\.ya?ml$/i.test(file)) {
    collectPolicyIps(content, 0, exempt)
    return exempt
  }
  if (!isCodeFile(file)) return exempt

  const hasUrl = /\bURL\b/.test(content)
  const hasPolicy = /\bips\b/.test(content) && /\b(?:deny|ask)\b/.test(content)
  const hasRoute = /\broute\b/.test(content)
  const hasBlockList = /\bBlockList\b/.test(content)
  if (!hasUrl && !hasPolicy && !hasRoute && !hasBlockList) return exempt
  if (blankComments(content, file).fallback) return exempt

  const tokens: Token[] = []
  try {
    const iterator = /\.[jt]sx$/i.test(file) ? jsTokens(content, { jsx: true }) : jsTokens(content)
    let start = 0
    for (const token of iterator) {
      if (token.type !== 'WhiteSpace' && token.type !== 'LineTerminatorSequence'
        && token.type !== 'SingleLineComment' && token.type !== 'MultiLineComment'
        && token.type !== 'HashbangComment') {
        tokens.push({ value: token.value, type: token.type, start })
      }
      start += token.value.length
    }
  } catch {
    return exempt
  }

  const at = (i: number): string | undefined => tokens[i]?.value
  const punct = (i: number, value: string): boolean =>
    tokens[i]?.type === 'Punctuator' && tokens[i]?.value === value
  const member = (i: number): boolean => punct(i, '.') || punct(i, '?.')

  function simpleArgs(open: number, close: string): { args: Token[][]; end: number } | undefined {
    const args: Token[][] = [[]]
    for (let i = open + 1; i < tokens.length && i <= open + 64; i++) {
      const token = tokens[i]
      if (token === undefined) return undefined
      if (punct(i, close)) {
        if (args.at(-1)?.length === 0) args.pop()
        return { args, end: i }
      }
      if (punct(i, ',')) {
        if (args.at(-1)?.length === 0) return undefined
        args.push([])
      } else {
        if (token.type === 'Punctuator' && ['(', ')', '[', ']', '{', '}', ';'].includes(token.value)) {
          return undefined
        }
        args.at(-1)?.push(token)
      }
    }
    return undefined
  }

  function single(args: Token[][] | undefined, index: number): Token | undefined {
    const arg = args?.[index]
    return arg?.length === 1 ? arg[0] : undefined
  }

  function exemptIp(token: Token | undefined): void {
    if (token !== undefined && literal(token) !== undefined && IP_LITERAL.test(token.value)) {
      exempt.add(token.start)
    }
  }

  const constructors = new Set<string>()
  const namespaces = new Set<string>()
  const instances = new Set<string>()

  if (hasBlockList) {
    for (let i = 0; i < tokens.length; i++) {
      const moduleName = literal(tokens[i])
      if (moduleName !== 'net' && moduleName !== 'node:net') continue

      if (at(i - 1) === 'from') {
        let begin = i - 2
        const limit = Math.max(0, i - 100)
        while (begin >= limit && at(begin) !== 'import' && !punct(begin, ';')) begin--
        if (begin < limit || at(begin) !== 'import') continue
        const clause = tokens.slice(begin + 1, i - 1)
        const first = clause[0]
        if (isIdentifier(first) && (clause.length === 1 || clause[1]?.value === ',')) {
          namespaces.add(first.value)
        }
        for (let j = 0; j < clause.length; j++) {
          if (clause[j]?.value === '*' && clause[j + 1]?.value === 'as' && isIdentifier(clause[j + 2])) {
            namespaces.add(clause[j + 2]!.value)
          }
          if (clause[j]?.value === '{') {
            for (let k = j + 1; k < clause.length && clause[k]?.value !== '}'; k++) {
              const item = clause[k]
              if (item?.value === 'BlockList' && (clause[k - 1]?.value === '{' || clause[k - 1]?.value === ',')) {
                if (clause[k + 1]?.value === 'as' && isIdentifier(clause[k + 2])) {
                  constructors.add(clause[k + 2]!.value)
                } else if (clause[k + 1]?.value === ',' || clause[k + 1]?.value === '}') {
                  constructors.add('BlockList')
                }
              }
            }
          }
        }
      } else if (at(i - 2) === 'require' && punct(i - 1, '(') && punct(i + 1, ')')) {
        const req = i - 2
        if (member(req - 1) || !punct(req - 1, '=')) continue
        if (isIdentifier(tokens[req - 2]) && ['const', 'let', 'var'].includes(at(req - 3) ?? '')) {
          const name = at(req - 2)!
          if (punct(i + 2, '.') && at(i + 3) === 'BlockList') constructors.add(name)
          else if (!member(i + 2)) namespaces.add(name)
        } else if (punct(req - 2, '}')) {
          let begin = req - 3
          const limit = Math.max(0, req - 100)
          while (begin >= limit && !punct(begin, '{') && !punct(begin, ';')) begin--
          if (begin < limit || !punct(begin, '{') || !['const', 'let', 'var'].includes(at(begin - 1) ?? '')) continue
          for (let j = begin + 1; j < req - 2; j++) {
            if (at(j) !== 'BlockList' || (!punct(j - 1, '{') && !punct(j - 1, ','))) continue
            if (punct(j + 1, ':') && isIdentifier(tokens[j + 2])) constructors.add(at(j + 2)!)
            else if (punct(j + 1, ',') || punct(j + 1, '}')) constructors.add('BlockList')
          }
        }
      }
    }
  }

  const declarations = new Map<string, number>()
  const writes = new Map<string, number>()
  const modifiedMethods = new Set<string>()

  if (constructors.size > 0 || namespaces.size > 0) {
    for (let i = 0; i < tokens.length; i++) {
      const token = tokens[i]
      if (!isIdentifier(token)) continue
      const name = token.value
      if (['const', 'let', 'var', 'function', 'class'].includes(at(i - 1) ?? '')) {
        declarations.set(name, (declarations.get(name) ?? 0) + 1)
      }
      if (!member(i - 1)) {
        const next = tokens[i + 1]
        if (next?.type === 'Punctuator'
          && /^(?:=|\*\*=|&&=|\|\|=|\?\?=|[+\-*/%&|^]=|\+\+|--)$/.test(next.value)) {
          writes.set(name, (writes.get(name) ?? 0) + 1)
        }
        if ((punct(i - 1, '++') || punct(i - 1, '--'))) {
          writes.set(name, (writes.get(name) ?? 0) + 1)
        }
        if (member(i + 1) && BLOCKLIST_METHODS.has(at(i + 2) ?? '') && punct(i + 3, '=')) {
          modifiedMethods.add(name)
        }
      }
    }
  }

  for (const name of constructors) {
    if ((declarations.get(name) ?? 0) > 1 || (writes.get(name) ?? 0) > 1) constructors.delete(name)
  }
  for (const name of namespaces) {
    if ((declarations.get(name) ?? 0) > 1 || (writes.get(name) ?? 0) > 1) namespaces.delete(name)
  }

  function constructorEnd(i: number): number | undefined {
    if (at(i) !== 'new' || member(i - 1)) return undefined
    let j = i + 1
    const name = at(j)
    if (name === undefined || !isIdentifier(tokens[j])) return undefined
    if (constructors.has(name)) {
      j++
    } else if (namespaces.has(name) && punct(j + 1, '.') && at(j + 2) === 'BlockList') {
      j += 3
    } else {
      return undefined
    }
    return punct(j, '(') && punct(j + 1, ')') ? j + 2 : undefined
  }

  if (constructors.size > 0 || namespaces.size > 0) {
    for (let i = 0; i < tokens.length; i++) {
      if (at(i) !== 'const' || !isIdentifier(tokens[i + 1])) continue
      const name = at(i + 1)!
      let init = i + 2
      if (punct(init, ':')) {
        init++
        const limit = Math.min(tokens.length, init + 8)
        while (init < limit && !punct(init, '=') && !punct(init, ';')) init++
      }
      if (!punct(init, '=')) continue
      const end = constructorEnd(init + 1)
      if (end === undefined) continue

      const previous = tokens[end - 1]!
      const next = tokens[end]
      const terminated = next === undefined || punct(end, ';') || punct(end, '}')
        || (content.slice(previous.start + previous.value.length, next.start).includes('\n')
          && isIdentifier(next))
      if (!terminated) continue
      if ((declarations.get(name) ?? 0) !== 1 || (writes.get(name) ?? 0) !== 1 || modifiedMethods.has(name)) continue
      instances.add(name)
    }
  }

  // Without scope analysis, reject bindings that may be shadowed or escape to other code.
  if (constructors.size > 0 || namespaces.size > 0) {
    const importBindings = new Set<number>()
    for (let i = 0; i < tokens.length; i++) {
      const moduleName = literal(tokens[i])
      if (moduleName !== 'net' && moduleName !== 'node:net') continue
      let begin = -1
      let end = -1
      if (at(i - 1) === 'from') {
        end = i - 1
        for (let j = i - 2; j >= Math.max(0, i - 100); j--) {
          if (at(j) === 'import') {
            begin = j + 1
            break
          }
          if (punct(j, ';')) break
        }
      } else if (at(i - 2) === 'require' && punct(i - 1, '(')) {
        end = i - 3
        for (let j = end - 1; j >= Math.max(0, end - 100); j--) {
          if (['const', 'let', 'var'].includes(at(j) ?? '')) {
            begin = j + 1
            break
          }
          if (punct(j, ';')) break
        }
      }
      if (begin >= 0) {
        for (let j = begin; j < end; j++) importBindings.add(j)
      }
    }

    const invalidConstructors = new Set<string>()
    const invalidNamespaces = new Set<string>()
    for (let i = 0; i < tokens.length; i++) {
      const token = tokens[i]
      if (!isIdentifier(token)) continue
      const name = token.value
      if (member(i - 1)) continue

      if (instances.has(name)) {
        const declaration = at(i - 1) === 'const'
        const method = at(i + 2) ?? ''
        const methodCall = punct(i + 1, '.') && punct(i + 3, '(')
          && (BLOCKLIST_METHODS.has(method) || method === 'check')
        if (!declaration && !methodCall) instances.delete(name)
      }
      if (constructors.has(name) && !importBindings.has(i)) {
        const constructed = at(i - 1) === 'new'
        const typeAnnotation = punct(i - 1, ':') && punct(i + 1, '=')
        if (!constructed && !typeAnnotation) invalidConstructors.add(name)
      }
      if (namespaces.has(name) && !importBindings.has(i)) {
        if (!punct(i + 1, '.')) {
          invalidNamespaces.add(name)
        } else if (at(i + 2) === 'BlockList' && punct(i + 3, '=')) {
          invalidNamespaces.add(name)
        }
      }
    }

    // Instances declared through a shadowed constructor cannot be trusted either.
    for (let i = 0; i < tokens.length; i++) {
      if (at(i) !== 'const' || !instances.has(at(i + 1) ?? '')) continue
      for (let j = i + 2; j < Math.min(tokens.length, i + 12); j++) {
        if (punct(j, ';')) break
        if (at(j) === 'new') {
          const name = at(j + 1) ?? ''
          if (invalidConstructors.has(name) || invalidNamespaces.has(name)) {
            instances.delete(at(i + 1)!)
          }
          break
        }
      }
    }
    for (const name of invalidConstructors) constructors.delete(name)
    for (const name of invalidNamespaces) namespaces.delete(name)
  }

  function markBlockList(open: number): void {
    const call = simpleArgs(open, ')')
    if (call === undefined) return
    const method = at(open - 1)
    const { args } = call
    const count = method === 'addAddress' ? 1 : 2
    if (args.length !== count && args.length !== count + 1) return
    if (args.length === count + 1) {
      const family = literal(single(args, count))
      if (family !== 'ipv4' && family !== 'ipv6') return
    }
    if (method === 'addSubnet') {
      const prefix = single(args, 1)
      if (prefix?.type !== 'NumericLiteral' || !/^\d{1,2}$/.test(prefix.value) || Number(prefix.value) > 32) return
    }
    const ips = method === 'addRange' ? [single(args, 0), single(args, 1)] : [single(args, 0)]
    if (ips.some(ip => ip === undefined || literal(ip) === undefined || !IP_LITERAL.test(ip.value))) return
    for (const ip of ips) exemptIp(ip)
  }

  interface Frame {
    delimiter: string
    open: number
    commas: number
    url: boolean
  }
  const stack: Frame[] = []

  for (let i = 0; i < tokens.length; i++) {
    const token = tokens[i]!

    if (hasPolicy && token.type === 'NoSubstitutionTemplate') {
      const escapes = token.value.match(/\\[\s\S]/g) ?? []
      // Escapes other than doubled backslashes can change the YAML structure at runtime.
      if (escapes.every(escape => escape === '\\\\')) {
        collectPolicyIps(token.value.slice(1, -1), token.start + 1, exempt)
      }
    }

    if (hasUrl && literal(token) !== undefined) {
      const frame = stack.at(-1)
      if (frame?.url && frame.commas === 1 && punct(i - 1, ',') && i - 1 > frame.open + 1
        && (punct(i + 1, ')') || (punct(i + 1, ',') && punct(i + 2, ')')))) {
        exempt.add(token.start)
      }
    }

    if (token.type === 'Punctuator') {
      if (token.value === '(' || token.value === '[' || token.value === '{') {
        stack.push({
          delimiter: token.value,
          open: i,
          commas: 0,
          url: token.value === '(' && at(i - 2) === 'new' && at(i - 1) === 'URL' && !member(i - 3),
        })
      } else if (token.value === ')' || token.value === ']' || token.value === '}') {
        const expected = token.value === ')' ? '(' : token.value === ']' ? '[' : '{'
        if (stack.at(-1)?.delimiter === expected) stack.pop()
        else stack.length = 0
      } else if (token.value === ',') {
        const frame = stack.at(-1)
        if (frame !== undefined) frame.commas++
      }
    }

    if (hasRoute && isIdentifier(token) && punct(i + 1, '(')
      && IP_COMMANDS.has(literal(tokens[i + 2]) ?? '')
      && punct(i + 3, ',') && punct(i + 4, '[')) {
      const call = simpleArgs(i + 4, ']')
      if (call !== undefined && (punct(call.end + 1, ')') || punct(call.end + 1, ','))) {
        const args = call.args.map(arg => arg.length === 1 ? literal(arg[0]) : undefined)
        let j = 0
        while (j < args.length && ROUTE_FLAGS.has(args[j] ?? '')) j++
        if (args.length === j + 3 && args[j] === 'route' && args[j + 1] === 'get') {
          exemptIp(single(call.args, j + 2))
        }
      }
    }

    if ((instances.size > 0 || constructors.size > 0 || namespaces.size > 0)
      && BLOCKLIST_METHODS.has(token.value) && punct(i - 1, '.') && punct(i + 1, '(')) {
      const receiver = i - 2
      if (isIdentifier(tokens[receiver]) && instances.has(at(receiver)!) && !member(receiver - 1)) {
        markBlockList(i + 1)
      } else if (punct(receiver, ')') && punct(receiver - 1, '(')) {
        for (const length of [4, 6]) {
          const begin = receiver + 1 - length
          if (constructorEnd(begin) === receiver + 1) {
            markBlockList(i + 1)
            break
          }
        }
      }
    }
  }

  return exempt
}
