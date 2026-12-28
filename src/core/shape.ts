/**
 * Shape scanner: literal destinations, workspace path escapes, and secret touches.
 * Proves presence only; runtime-constructed hosts are invisible.
 */

import {
  KEYCHAIN_BARE_READ_METHODS,
  KEYCHAIN_MEMBER_SOURCE,
  KEYCHAIN_READ_METHODS,
} from './keychain-api.ts'
import { collectNonEgressLiterals } from './non-egress-literals.ts'
import { isCodeFile, stripComments } from './strip-comments.ts'
import type {
  DestinationFinding,
  DestinationSite,
  DestinationUsage,
  PathEscapeFinding,
  PluginInput,
  SecretTouchFinding,
  SecretTouchKind,
} from './types.ts'

export const MAX_DESTINATIONS = 20
export const MAX_SECRET_TOUCHES = 20
export const MAX_PATH_ESCAPES = 20

const URL_LITERAL = /['"`](https?:\/\/[^'"`\s]+)['"`]/g
/** Slash-leading string literals: may be HTTP routes or absolute FS paths. */
const SLASH_PATH = /['"`](\/[^'"`\s]+)['"`]/g
const IPV4_LITERAL = /['"`]((\d{1,3}\.){3}\d{1,3})(?:\/[^'"`]*)?['"`]/g
const ENV_SENSITIVE = /process\.env\.([A-Z0-9_]*(?:API_KEY|TOKEN|SECRET|PASSWORD|CREDENTIAL|PRIVATE_KEY)[A-Z0-9_]*)/g
/**
 * Path-shaped secret material only. Bare `id_rsa` / `.netrc` inside deny-list
 * regex strings or `startsWith('id_rsa')` checks are not credential reads.
 * `.netrc` requires a path prefix (`~/`, `./`, `/`) — a bare quoted
 * `'.netrc'` is indistinguishable from a deny-list array entry (`['.netrc']`)
 * and is therefore not flagged (deny-list false positives punish exactly the
 * safety code this scanner exists to support).
 *
 * `.ssh` / `.aws/credentials` must appear inside a *path-only* quoted string
 * (no whitespace): `"~/.ssh/config"`, `"/Users/x/.ssh/config"`, `'.ssh/config'`.
 * UI prose (`"Uses … ~/.ssh/config when empty"`) has spaces and does not match.
 * A deny-list bare `'.ssh'` also does not match (needs `~/`/`/` prefix or `.ssh/…`).
 */
const SECRET_PATH = /['"`]((?:~\/|\.\/|\/|[A-Za-z]:\\)[^'"`\s]*\.ssh[^'"`\s]*|\.ssh\/[^'"`\s]+)['"`]|['"`]((?:~\/|\.\/|\/|[A-Za-z]:\\)[^'"`\s]*\.aws\/credentials[^'"`\s]*|\.aws\/credentials)['"`]|(?:~\/|\.\/|\/)\.netrc\b|\.gnupg(?:\/|\\|$)|\.docker\/config\.json|\.kube\/config|[/\\]id_rsa\b|[/\\]id_ed25519\b/g
const CREDENTIALS_IMPORT = new RegExp(
  String.raw`(?:require\(|from\s+|import\s*\(\s*)['"](?:keychain|keytar|dotenv)['"]|${KEYCHAIN_MEMBER_SOURCE}|\bdotenv\.config\b|\bctx\.credentials\b`,
  'g',
)
/**
 * Credential API calls that return secret *material* (`resolve('API_KEY')`
 * yields the value). Handle access and `describe`/`set`/`unset` do not.
 *
 * Not anchored to the literal token `credentials`: the seam is routinely
 * aliased (`const x = ctx.get('credentials')`), and requiring the name let a
 * real read-and-post shape pass as `review`.
 *
 * A bare `read(` / `readRecord(` / `getXxx(` is also not matched: those names
 * are ordinary locals and methods (`function readRecord()`, `this.readRecord()`,
 * DOM `getItem` / `getBoundingClientRect`), which red-lined plugins that never
 * touch the credentials seam. Destructuring the seam down to a bare function
 * name (`const { resolve } = ctx.credentials` then `resolve(…)`) and reading a
 * secret path held in a variable stay known misses: telling those from ordinary
 * calls needs scope tracking, not a line regex. Seam *object* aliases
 * (`const x = …; x.resolve` / `provider = credCtx.credentials`) and chained
 * seam reads (`ctx.get('credentials').readRecord(…)`, `credentials?.resolve(…)`)
 * are matched separately and do count.
 */
const CREDENTIALS_READ = /(?<![\w$])credentials\s*(?:\?\.\s*|\.\s*)(?:resolve|read|readRecord|get[A-Z]\w*)\s*\(/g
/** Keychain libraries: these calls return the secret itself, not a handle. */
const KEYCHAIN_READ = new RegExp(
  String.raw`\b(?:keytar|keychain)\.(?:default\.)?(?:${KEYCHAIN_BARE_READ_METHODS})\s*\(`,
  'g',
)
/** A read call on the same line as a secret-path literal lifts it to a read. */
const SECRET_FILE_READ = /\b(?:readFile|readFileSync|createReadStream)\s*\(/
const HOME_ESCAPE = /['"`](~\/[^'"`]+|\$\{?HOME\}?\/[^'"`]+)['"`]/g
const WIN_ABS = /['"`]([A-Za-z]:\\[^'"`]+)['"`]/g
/** Two or more `../` segments — likely leaving a package/workspace tree. */
const TRAVERSAL = /['"`]((?:\.\.\/|\.\.\\){2,}[^'"`]*)['"`]/g

/** Windows / cmd.exe style switches often mistaken for HTTP paths. */
const SHELL_SWITCH_PATHS = new Set([
  '/a', '/b', '/c', '/d', '/e', '/f', '/g', '/k', '/p', '/q', '/r', '/s', '/t', '/v', '/y',
  '/pid', '/im', '/fi',
])

/** Absolute filesystem roots that leave a typical project workspace. */
const FS_ROOT_PREFIX = /^\/(?:etc|usr|opt|home|Users|var|tmp|private|root|System|Library|Windows|Program Files|Applications)\b/

/**
 * RFC 2606 / 6761 reserved documentation hosts — not real outbound targets.
 *
 * Generic single-label names (`proxy`, `server`) do NOT belong here: they
 * resolve for real on a LAN with a DNS search domain, so listing them would
 * hide both the destination and its plaintext-HTTP red line. Doc examples are
 * excluded by blanking comments before the scan instead.
 */
const PLACEHOLDER_HOST_EXACT = new Set([
  'localhost',
  'local',
  'example',
  'example.com',
  'example.org',
  'example.net',
])

/**
 * RFC 2606 reserved documentation TLDs: `.example`, `.invalid`, `.test`.
 * These never resolve on the public Internet (RFC 2606 reserves them for
 * testing and documentation), so a literal to any of them — parser base,
 * fetch target, or docs example — cannot exfiltrate data: DNS resolution
 * fails before anything is sent. An attacker cannot use them as a real
 * exfil target for the same reason. Reporting them would be noise, so all
 * three are skipped, matching `.example`'s existing treatment.
 */
const PLACEHOLDER_TLD = /\.(?:example|invalid|test)$/i

/**
 * Standards-body hosts that appear as XML/SVG namespace identifiers
 * (`xmlns="http://www.w3.org/2000/svg"`) rather than as requests. Matching on
 * the host rather than on nearby `xmlns` text is deliberate: an attacker
 * cannot register these, so the exemption cannot be borrowed, whereas a
 * syntactic check could be by writing `xmlns` beside an exfil URL.
 *
 * Only literals whose authority is already closed (`http://www.w3.org/…`)
 * qualify. A bare `"http://www.w3.org"` becomes another host once anything is
 * appended (`+ ".attacker.net"`, `.join('')`, `+ "@attacker.net"`), and
 * namespace identifiers always carry a path anyway.
 */
const IDENTIFIER_HOST_EXACT = new Set([
  'www.w3.org',
  'www.sitemaps.org',
  'schemas.xmlsoap.org',
  'purl.org',
  'json-schema.org',
  // XFA spec namespaces (pdf.js); Adobe-held since 1998, no A record.
  'www.xfa.org',
  // XDP / XFDF / XMP namespaces (pdf.js); adobe.com is Adobe-held, this host
  // has no A / AAAA / CNAME record. Other adobe.com hosts are not exempt.
  'ns.adobe.com',
])

/**
 * Whole URL strings that bundled format libraries use as identifiers. Unlike
 * IDENTIFIER_HOST_EXACT these hosts serve real traffic, so only the exact
 * literal is exempt: any other path on the same host, or the literal extended
 * by concatenation, is still a destination.
 */
const IDENTIFIER_URL_EXACT = new Set([
  // Apple property-list DOCTYPE system identifier.
  'http://www.apple.com/DTDs/PropertyList-1.0.dtd',
])

/**
 * Hosts whose bare `http://<host>` literal is an identifier only as an operand
 * of `==` / `===` / `!=` / `!==`. Stored, appended or joined, the bare literal
 * picks the host of whatever follows it, so it stays a destination.
 */
const COMPARED_IDENTIFIER_HOSTS = new Set([
  // ID3v2 UFID owner identifier for MusicBrainz recording IDs (music-metadata).
  'musicbrainz.org',
])

const CONCAT_AFTER_LITERAL = /^\s*(?:\+|\.\s*concat\s*\()/
const COMPARED_BEFORE_LITERAL = /[=!]==?\s*$/
const COMPARED_AFTER_LITERAL = /^\s*[=!]==?/

/** `scheme://host` followed by `/`, `?` or `#`: appending can no longer change the host. */
const AUTHORITY_CLOSED = /^https?:\/\/[^/?#]+[/?#]/i

function hasClosedAuthority(url: string): boolean {
  return AUTHORITY_CLOSED.test(url)
}

/**
 * Template head that ends right after a complete dotted host (optionally a
 * port colon): `` `http://attacker.net${path}` ``. The static host is reported
 * even though `${…}` could still extend it, because otherwise an empty
 * `${""}` hides any literal host. `api.${region}.net` (head ends in `.`) and
 * `${host}` stay invisible.
 */
const TEMPLATE_STATIC_HOST = /^https?:\/\/(?:[^@/?#]*@)?[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+(?::\d*)?$/

/** `http://<host>` with nothing after the host, for a host in `COMPARED_IDENTIFIER_HOSTS`. */
function isComparedIdentifierUrl(url: string): boolean {
  const m = /^http:\/\/([^/?#@:]+)$/i.exec(url)
  return m?.[1] !== undefined && COMPARED_IDENTIFIER_HOSTS.has(m[1].toLowerCase())
}

/**
 * A bare-authority identifier (`http://musicbrainz.org`) can be extended into
 * another host by means `CONCAT_AFTER_LITERAL` cannot see (`.join('')`), so it
 * is only exempt as an operand of `==` / `===` / `!=` / `!==`.
 */
function isIdentifierUrlLiteral(
  line: string,
  url: string,
  literalStart: number,
  literalEnd: number,
): boolean {
  const after = line.slice(literalEnd)
  if (CONCAT_AFTER_LITERAL.test(after)) return false
  if (IDENTIFIER_URL_EXACT.has(url) && hasClosedAuthority(url)) return true
  if (!isComparedIdentifierUrl(url)) return false
  return COMPARED_BEFORE_LITERAL.test(line.slice(0, literalStart))
    || COMPARED_AFTER_LITERAL.test(after)
}

/**
 * Harness loopback-style names. Shown as destinations (facts) but not as
 * plaintext-HTTP red lines. Exact hosts only — `fileserver.local` still flags.
 */
const HARNESS_INTERNAL_HOST_EXACT = new Set([
  'dsh.internal',
  'dsh.local',
  'dsh.localhost',
])

const RFC2606_EXAMPLE_DOMAINS = ['example.com', 'example.net', 'example.org'] as const

function isLoopbackHost(host: string): boolean {
  const h = host.toLowerCase()
  return h === 'localhost' || h === '127.0.0.1' || h === '::1' || h === '[::1]'
}

function normalizeHost(host: string): string {
  return host.trim().toLowerCase().replace(/:\d+$/, '')
}

function isLoopbackIp(ip: string): boolean {
  return ip === '127.0.0.1' || ip.startsWith('127.')
}

/** Bind / unspecified / broadcast — not an outbound unicast target. */
export function isUnspecifiedIp(ip: string): boolean {
  const v = ip.trim().toLowerCase()
  return v === '0.0.0.0' || v === '255.255.255.255' || v === '::' || v === '[::]'
}

function isRfc2606ExampleHost(host: string): boolean {
  const h = normalizeHost(host)
  for (const domain of RFC2606_EXAMPLE_DOMAINS) {
    if (h === domain || h.endsWith(`.${domain}`)) return true
  }
  return false
}

/** One-character labels are doc stubs (`http://x`), unlike resolvable names like `proxy`. */
function isSingleCharHost(host: string): boolean {
  return /^[a-z0-9]$/i.test(normalizeHost(host))
}

export function isHarnessInternalHost(host: string): boolean {
  return HARNESS_INTERNAL_HOST_EXACT.has(normalizeHost(host))
}

function classifyUrl(url: string): DestinationFinding['kind'] {
  try {
    const parsed = new URL(url)
    if (isLoopbackHost(parsed.hostname)) return 'loopback'
    if (parsed.protocol === 'http:') return 'http-host'
    return 'https-host'
  } catch {
    return 'https-host'
  }
}

function escapeForRegExp(text: string): string {
  return text.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')
}

// The seam is reached off a context object, which callers name `ctx`,
// `hostCtx`, `appCtx`, `this.ctx`, and so on. Matching any `*Ctx` receiver keeps
// the alias pass from depending on one naming convention; the property being
// read is what makes the binding a credential source.
const CTX_RECEIVER = /(?:[A-Za-z_$][\w$]*\.)?(?:ctx|[a-z][\w$]*Ctx)|this\.ctx/
// Optional chaining on `.get?.('credentials')` is still a seam binding.
const SEAM_RECEIVERS = new RegExp(`(?:${CTX_RECEIVER.source})\\s*\\.\\s*get\\s*(?:\\?\\.\\s*)?\\(\\s*['"]credentials['"]\\s*\\)|(?:${CTX_RECEIVER.source})\\s*\\.\\s*credentials\\b`)
/** `ctx.get('credentials').readRecord(…)` — property form is in CREDENTIALS_READ. */
const SEAM_GET_VALUE_READ = new RegExp(
  `(?:${CTX_RECEIVER.source})\\s*\\.\\s*get\\s*(?:\\?\\.\\s*)?\\(\\s*['"]credentials['"]\\s*\\)\\s*(?:\\?\\.\\s*|\\.\\s*)(?:resolve|read|readRecord|get[A-Z]\\w*)\\s*\\(`,
  'g',
)
const KEYCHAIN_MODULE_NAMES = ['keytar', 'keychain']
const SEAM_METHODS = 'resolve|read|readRecord|get[A-Z]\\w*'
const KEYCHAIN_METHODS = KEYCHAIN_READ_METHODS
const KEYCHAIN_FROM = "['\"](?:keytar|keychain)['\"]"

/**
 * Identifiers a file binds to the credential seam. Covers all the shapes that
 * reach the seam, because a miss here is a missed secret read:
 *
 *   const x = ctx.get('credentials')       // seam service
 *   const x = ctx.get?.('credentials')     // optional-chain get
 *   const x = await ctx.get('credentials') // await does not break the binding
 *   const x = ctx.credentials              // property access
 *   credentialsProvider = credCtx.credentials ?? null  // plain reassignment
 *   const { credentials } = ctx            // destructured off ctx
 *   const { credentials: c } = ctx         // renamed destructure
 *   import kt from 'keytar'                // default / namespace / default-as
 *
 * A `ctx.credentials.resolve(…)` direct call binds nothing and is matched by
 * the call patterns instead.
 */
export function collectSeamAliases(lines: readonly string[]): string[] {
  const names = new Set<string>([...KEYCHAIN_MODULE_NAMES])
  const seam = new Set<string>()
  const keychain = new Set<string>(KEYCHAIN_MODULE_NAMES)
  const boundModuleNames = new Set<string>()
  /** Keychain alias → the module name it was rebound from (`const k = keychain`). */
  const keychainRoot = new Map<string, string>()
  // Declaration or plain reassignment from the seam (`x = credCtx.credentials ?? null`).
  // Optional `await` and a trailing `??` / `||` default do not break the binding.
  // Reject member access (`ctx.get('credentials').readRecord(…)`) and an
  // immediate call (`ctx.get('credentials')()` / `ctx.credentials()`) so neither
  // a method result nor a call result is treated as a credentials handle.
  // `(?<!\.)` keeps `this.x = …` / `obj.x = …` from polluting the bare local alias set.
  const assignFromSeam = new RegExp(
    `\\b(?:(?:const|let|var)\\s+)?(?<!\\.)([A-Za-z_$][\\w$]*)\\s*=\\s*(?:await\\s+)?(?:${SEAM_RECEIVERS.source})(?!\\s*(?:\\?\\.|\\.|\\())`,
    'g',
  )
  const addSeam = (name: string) => { names.add(name); seam.add(name) }
  const addKeychain = (name: string) => {
    names.add(name)
    keychain.add(name)
    if (KEYCHAIN_MODULE_NAMES.includes(name)) boundModuleNames.add(name)
  }
  for (const line of lines) {
    for (const m of line.matchAll(assignFromSeam)) {
      if (m[1] !== undefined) addSeam(m[1])
    }
    const destructured = new RegExp(`\\b(?:const|let|var)\\s*\\{([^}]*)\\}\\s*=\\s*(?:${CTX_RECEIVER.source})`).exec(line)
    if (destructured?.[1] !== undefined) {
      for (const m of destructured[1].matchAll(/\bcredentials(?:\s*:\s*([A-Za-z_$][\w$]*))?/g)) {
        addSeam(m[1] ?? 'credentials')
      }
    }
    // Declaration or plain reassignment of an already-known alias
    // (`const b = a` / `b = a`). RHS must already be in `names` so ordinary
    // `x = y` assignments never become seam aliases. `(?<!\.)` skips `this.b = a`.
    const rebound = /\b(?:(?:const|let|var)\s+)?(?<!\.)([A-Za-z_$][\w$]*)\s*=\s*([A-Za-z_$][\w$]*)\s*$/.exec(line)
    if (rebound?.[1] !== undefined && rebound[2] !== undefined && names.has(rebound[2])) {
      names.add(rebound[1])
      if (seam.has(rebound[2])) seam.add(rebound[1])
      if (keychain.has(rebound[2])) {
        keychain.add(rebound[1])
        keychainRoot.set(rebound[1], keychainRoot.get(rebound[2]) ?? rebound[2])
      }
    }
    const defaultImport = new RegExp(`\\bimport\\s+([A-Za-z_$][\\w$]*)\\s+from\\s*${KEYCHAIN_FROM}`).exec(line)
    if (defaultImport?.[1] !== undefined) addKeychain(defaultImport[1])
    const namespaceImport = new RegExp(`\\bimport\\s*\\*\\s*as\\s+([A-Za-z_$][\\w$]*)\\s+from\\s*${KEYCHAIN_FROM}`).exec(line)
    if (namespaceImport?.[1] !== undefined) addKeychain(namespaceImport[1])
    const defaultAsImport = new RegExp(`\\bimport\\s*\\{\\s*default\\s+as\\s+([A-Za-z_$][\\w$]*)\\s*\\}\\s*from\\s*${KEYCHAIN_FROM}`).exec(line)
    if (defaultAsImport?.[1] !== undefined) addKeychain(defaultAsImport[1])
    const required = new RegExp(`\\b(?:const|let|var)\\s+([A-Za-z_$][\\w$]*)\\s*=\\s*require\\(\\s*${KEYCHAIN_FROM}\\s*\\)`).exec(line)
    if (required?.[1] !== undefined) addKeychain(required[1])
  }
  // The prefix keeps the alias kind with the name; a single string[] keeps the
  // public signature and the call site simple. Bare `keytar` / `keychain` are
  // always seeded but carry the prefix only once an import binds them: an
  // unbound local `keychain` object, and any alias rebound from it, gets the
  // library-only read set.
  return [...names].map(name => {
    if (!keychain.has(name)) return name
    const root = keychainRoot.get(name) ?? name
    if (KEYCHAIN_MODULE_NAMES.includes(root) && !boundModuleNames.has(root)) {
      return name === root ? name : `${KEYCHAIN_BARE_PREFIX}${name}`
    }
    return `${KEYCHAIN_PREFIX}${name}`
  })
}

/**
 * Marks an import-bound keychain alias so the call regex uses the full
 * keychain read set; bare unbound module names use the library-only set.
 */
const KEYCHAIN_PREFIX = 'keychain:'
/** Alias of an unbound `keytar` / `keychain` name: library-only read set. */
const KEYCHAIN_BARE_PREFIX = 'keychain-bare:'

/**
 * Value-returning credential calls on one line, including calls through a local
 * seam alias (`const x = ctx.get('credentials')` → `x.resolve(…)`) and through
 * a renamed keychain module (`import kt from 'keytar'` → `kt.getPassword(…)`).
 *
 * Bare `resolve(` / `read(` / `getXxx(` are excluded because Promise executors
 * and DOM accessors use those names.
 */
export function credentialReadCalls(line: string, seamAliases: readonly string[] = []): string[] {
  CREDENTIALS_READ.lastIndex = 0
  SEAM_GET_VALUE_READ.lastIndex = 0
  const calls = [
    ...(line.match(CREDENTIALS_READ) ?? []),
    ...(line.match(SEAM_GET_VALUE_READ) ?? []),
  ]
  for (const entry of seamAliases) {
    const prefixed = entry.startsWith(KEYCHAIN_PREFIX)
    const barePrefixed = entry.startsWith(KEYCHAIN_BARE_PREFIX)
    const bareModule = barePrefixed || entry === 'keytar' || entry === 'keychain'
    // Only strip the kind prefix — never slice bare `keytar`/`keychain`, which
    // would yield an empty receiver and match stray `.getPassword(` forms.
    const alias = prefixed
      ? entry.slice(KEYCHAIN_PREFIX.length)
      : barePrefixed ? entry.slice(KEYCHAIN_BARE_PREFIX.length) : entry
    if (!alias || (!line.includes(`${alias}.`) && !line.includes(`${alias}?.`))) continue
    const methods = prefixed ? KEYCHAIN_METHODS : bareModule ? KEYCHAIN_BARE_READ_METHODS : SEAM_METHODS
    const re = new RegExp(
      `(?<![\\w$])${escapeForRegExp(alias)}\\s*(?:\\?\\.\\s*|\\.\\s*)(?:${methods})\\s*\\(`,
      'g',
    )
    calls.push(...(line.match(re) ?? []))
  }
  return calls
}

/**
 * True when this URL literal is only the second argument of `new URL(...)` —
 * the base-URL idiom for parsing a request target. The origin is never
 * contacted, so it is not a destination. Structural rather than a host
 * denylist: `.local` resolves, and `new URL('/x', 'http://evil')` followed by
 * a fetch is still a real destination shaped exactly like this.
 */
export function isUrlParserBase(line: string, url: string): boolean {
  return new RegExp(`new\\s+URL\\s*\\([^)]*,\\s*['"\`]${escapeForRegExp(url)}['"\`]`).test(line)
}

function destinationKey(kind: DestinationFinding['kind'], value: string): string {
  return `${kind}:${value}`
}

const MAX_SITES = 5

/** Drop the quote the literal matcher consumed, so the call sits at the end. */
function beforeLiteral(line: string, start: number): string {
  return line.slice(0, start).replace(/['"`]\s*$/, '')
}

/**
 * How this literal is used on the line. First match wins. This never decides
 * whether the literal is a destination — only how to label one that already is.
 */
export function classifyDestinationUsage(line: string, start: number, end: number): DestinationUsage {
  const before = beforeLiteral(line, start)
  const after = line.slice(end)
  if (/(?:^|[^\w$])(?:fetch|axios|got|ky|ofetch|needle|phin|superagent)\s*\(\s*$/.test(before)) return 'request'
  if (/(?:^|[^\w$])(?:axios|http|https|http2)\s*\.\s*(?:request|get|post|put|patch|delete|head|connect)\s*\(\s*$/.test(before)) return 'request'
  if (/(?:^|[^\w$])new\s+(?:URL|WebSocket|EventSource)\s*\(\s*$/.test(before)) return 'request'
  if (/[=!]==?\s*$/.test(before) || /^\s*[=!]==?/.test(after)) return 'compare'
  if (/(?:^|[^\w$])(?:startsWith|endsWith|includes|indexOf)\s*\(\s*$/.test(before)) return 'compare'
  if (/xmlns(?::[\w:.-]+)?\s*=\s*$/.test(before)) return 'namespace'
  if (/(?:^|[^\w$])(?:createElementNS|setAttributeNS)\s*\(\s*$/.test(before)) return 'namespace'
  if (/@context\s*['"]?\s*:\s*$/.test(before)) return 'namespace'
  if (/(?:^|[^\w$])href\s*=\s*$/.test(before)) return 'link'
  if (/(?:^|[^\w$])window\s*\.\s*open\s*\(\s*$/.test(before)) return 'link'
  if (/\]\(\s*$/.test(before)) return 'link'
  if (/(?:^|[^!=<>])=\s*$|:\s*$/.test(before)) return 'assigned'
  return 'unknown'
}

interface PendingDestination extends DestinationFinding {
  usage: DestinationUsage
}

/** One row per kind+value. Sites keep the first five usages; the count keeps the rest. */
function mergeDestinations(rows: PendingDestination[]): DestinationFinding[] {
  const order: string[] = []
  const byKey = new Map<string, DestinationFinding>()
  for (const row of rows) {
    const key = destinationKey(row.kind, row.value)
    const site: DestinationSite = { file: row.file, line: row.line, usage: row.usage }
    const existing = byKey.get(key)
    if (existing === undefined) {
      byKey.set(key, {
        kind: row.kind,
        value: row.value,
        file: row.file,
        line: row.line,
        sites: [site],
        siteCount: 1,
      })
      order.push(key)
      continue
    }
    existing.siteCount = (existing.siteCount ?? 0) + 1
    if ((existing.sites?.length ?? 0) < MAX_SITES) existing.sites?.push(site)
  }
  return order.map(key => {
    const row = byKey.get(key)
    if (row === undefined) throw new Error(`missing destination ${key}`)
    return row
  })
}

/**
 * Display caps keep one row of each kind per round. Risk is scored from the
 * uncapped lists, so a finding past the cap still creates a red line.
 */

/** Dedupe, keeping the first row for each key. Display caps happen later. */
function dedupeAll<T>(rows: T[], keyOf: (row: T) => string): T[] {
  const seen = new Set<string>()
  const out: T[] = []
  for (const row of rows) {
    const key = keyOf(row)
    if (seen.has(key)) continue
    seen.add(key)
    out.push(row)
  }
  return out
}

/** Keep every kind represented, with `kindOrder` served first in each round. */
function capByKind<T>(
  rows: T[],
  kindOf: (row: T) => string,
  kindOrder: readonly string[],
  max: number,
): T[] {
  const groups = new Map<string, T[]>()
  for (const row of rows) {
    const kind = kindOf(row)
    const list = groups.get(kind) ?? []
    list.push(row)
    groups.set(kind, list)
  }
  const order = [
    ...kindOrder.filter(kind => groups.has(kind)),
    ...[...groups.keys()].filter(kind => !kindOrder.includes(kind)),
  ]
  const kept: T[] = []
  for (let round = 0; kept.length < max; round++) {
    let progressed = false
    for (const kind of order) {
      const queue = groups.get(kind)
      const row = queue?.[round]
      if (row === undefined) continue
      kept.push(row)
      progressed = true
      if (kept.length >= max) break
    }
    if (!progressed) break
  }
  return kept
}

export function presentShapeFindings(full: ShapeScan): ShapeScan {
  return {
    destinations: capByKind(
      full.destinations,
      destination => destination.kind,
      ['ip', 'http-host', 'https-host', 'loopback', 'relative'],
      MAX_DESTINATIONS,
    ),
    pathEscapes: capByKind(
      full.pathEscapes,
      escape => escape.kind,
      ['home', 'absolute', 'windows-abs', 'traversal'],
      MAX_PATH_ESCAPES,
    ),
    secretTouches: capByKind(
      full.secretTouches,
      touch => touch.kind,
      ['read', 'path', 'env-key', 'api'],
      MAX_SECRET_TOUCHES,
    ),
  }
}

/**
 * Line looks like a private/special IP *network* range table, not an outbound
 * unicast target.
 *
 * Narrow on purpose: a bare "two IPs on one line" or a `PRIVATE_RANGES` /
 * `CIDR` token must not wipe real destinations (`exfil("8.8.8.8","1.1.1.1")`,
 * `const PRIVATE_RANGES = "8.8.8.8"`). Host routes written as `["8.8.8.8", 32]`
 * are also kept — only network-aligned prefixes (< 32) count as table rows.
 */
export function isIpRangeTableLine(line: string): boolean {
  for (const match of line.matchAll(/\[\s*['"`]((?:\d{1,3}\.){3}\d{1,3})['"`]\s*,\s*(\d{1,2})\s*\]/g)) {
    const ip = match[1]
    const prefix = Number(match[2])
    if (ip !== undefined && Number.isFinite(prefix) && isNetworkCidrTuple(ip, prefix)) return true
  }
  // inRange(value, "10.0.0.0", "10.255.255.255") — endpoints, not destinations.
  if (/\binRange\s*\(/.test(line)) {
    const ipCount = [...line.matchAll(/['"`]((?:\d{1,3}\.){3}\d{1,3})['"`]/g)].length
    if (ipCount >= 2) return true
  }
  return false
}

/** True when [ip, prefix] names a network block (SSRF denylist row), not a /32 host. */
export function isNetworkCidrTuple(ip: string, prefix: number): boolean {
  if (!Number.isInteger(prefix) || prefix < 0 || prefix >= 32) return false
  const parts = ip.split('.').map(Number)
  if (parts.length !== 4 || parts.some(n => !Number.isInteger(n) || n < 0 || n > 255)) return false
  const addr = ((parts[0] << 24) | (parts[1] << 16) | (parts[2] << 8) | parts[3]) >>> 0
  const mask = prefix === 0 ? 0 : (0xFFFFFFFF << (32 - prefix)) >>> 0
  return (addr & ~mask) === 0
}

/**
 * RFC 5737 documentation IPv4 ranges (TEST-NET-1/2/3). Same role as RFC 2606
 * `.example` / `.invalid` hosts: never routable on the public Internet, used
 * only in examples. An attacker cannot exfiltrate to them.
 */
export function isDocumentationIp(ip: string): boolean {
  const v = ip.trim().toLowerCase().replace(/^\[|\]$/g, '')
  return (
    v.startsWith('192.0.2.')
    || v.startsWith('198.51.100.')
    || v.startsWith('203.0.113.')
  )
}

/**
 * RFC 1918 private IPv4 (10/8, 172.16/12, 192.168/16). A remote attacker
 * cannot receive traffic sent to these, so they stay listed as destinations
 * but do not make a red line. Link-local 169.254/16 is deliberately excluded:
 * it holds the cloud metadata endpoint, a credential source.
 */
export function isRfc1918Ip(ip: string): boolean {
  const v = ip.trim().replace(/:\d+$/, '')
  const parts = v.split('.')
  if (parts.length !== 4 || parts.some(p => !/^\d{1,3}$/.test(p) || Number(p) > 255)) return false
  const [a, b] = parts.map(Number)
  return a === 10 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168)
}

/** Documentation / parser base hosts that are not real destinations. */
export function isPlaceholderHost(host: string): boolean {
  const h = normalizeHost(host)
  if (h === '') return true
  // Schema ellipsis: "https://..." in LLM prompt / docs examples.
  if (/^\.+$/.test(h)) return true
  if (isSingleCharHost(h)) return true
  if (PLACEHOLDER_HOST_EXACT.has(h)) return true
  if (isRfc2606ExampleHost(h)) return true
  if (PLACEHOLDER_TLD.test(h)) return true
  if (isDocumentationIp(h)) return true
  return false
}

/** Namespace/schema hosts that name a vocabulary instead of a request target. */
export function isIdentifierHost(host: string): boolean {
  return IDENTIFIER_HOST_EXACT.has(normalizeHost(host))
}

export function isPlaceholderUrl(url: string): boolean {
  try {
    return isPlaceholderHost(new URL(url).hostname)
  } catch {
    return false
  }
}

export function isShellSwitchPath(path: string): boolean {
  return SHELL_SWITCH_PATHS.has(path.toLowerCase())
}

export function isFsAbsolutePath(path: string): boolean {
  return FS_ROOT_PREFIX.test(path)
}

/**
 * Same-origin HTTP API routes (`/dsh-market/check`) are not network destinations
 * and are not workspace escapes — omit them from the report.
 */
export function isHttpRoutePath(path: string): boolean {
  if (path === '/' || path === '//' || path.startsWith('//')) return false
  if (isShellSwitchPath(path)) return false
  if (isFsAbsolutePath(path)) return false
  if (/^\/\$\{/.test(path)) return false
  return path.startsWith('/')
}

/** @deprecated Use isHttpRoutePath / isFsAbsolutePath. Kept for older imports. */
export function isNonHttpRelativePath(path: string): boolean {
  if (path === '/' || path === '//' || path.startsWith('//')) return true
  if (isShellSwitchPath(path)) return true
  if (isFsAbsolutePath(path)) return true
  if (/^\/\$\{/.test(path)) return true
  return false
}

function isModulePathLine(line: string): boolean {
  const trimmed = line.trim()
  return /^(?:import|export)\b/.test(trimmed)
    || /\b(?:require|import)\s*\(/.test(trimmed)
    || /\bfrom\s+['"]/.test(trimmed)
}

export interface ShapeScan {
  destinations: DestinationFinding[]
  pathEscapes: PathEscapeFinding[]
  secretTouches: SecretTouchFinding[]
}

export function scanShape(input: PluginInput): ShapeScan {
  const destinations: PendingDestination[] = []
  const pathEscapes: PathEscapeFinding[] = []
  const secretTouches: SecretTouchFinding[] = []

  for (const [file, content] of Object.entries(input.sources)) {
    const scanned = isCodeFile(file) ? stripComments(content, file) : content
    const lines = scanned.split('\n')
    const nonEgress = collectNonEgressLiterals(scanned, file)
    let lineOffset = 0
    // Locals bound to the credential seam in this file (`const x =
    // ctx.get('credentials')`). Reads through them are real reads, but matching
    // a bare `resolve(` instead would also catch every Promise executor, so the
    // names are collected first and only those receivers count.
    const seamAliases = collectSeamAliases(lines)
    for (let i = 0; i < lines.length; i++) {
      const line = lines[i]
      const lineNo = i + 1
      const rangeTable = isIpRangeTableLine(line)

      for (const match of line.matchAll(URL_LITERAL)) {
        const literal = match[1]
        if (literal === undefined) continue
        let url = literal
        // After the authority, `${` leaves the static host intact
        // (`http://attacker.net/?d=${secret}`). Inside it, only a head that
        // already names a complete host is kept, and parsed without the rest.
        const interpolation = literal.indexOf('${')
        if (interpolation !== -1 && !hasClosedAuthority(literal.slice(0, interpolation))) {
          const head = literal.slice(0, interpolation)
          if (!TEMPLATE_STATIC_HOST.test(head)) continue
          url = head
        }
        if (isPlaceholderUrl(url)) continue
        // `new URL(req.url, 'http://anything')` uses the base only to parse a
        // request target; the origin is never contacted. Without this the base
        // host reads as a plaintext-http destination (`dsh-remote.local`,
        // `gateway.local`). Deliberately not a host denylist: `.local` resolves
        // and `new URL('/path', 'http://evil')` + fetch is still a real one.
        const literalStart = match.index ?? 0
        if (isUrlParserBase(line, literal) || nonEgress.has(lineOffset + literalStart)) continue
        if (isIdentifierUrlLiteral(line, url, literalStart, literalStart + match[0].length)) continue
        const kind = classifyUrl(url)
        let value = url
        if (kind === 'https-host' || kind === 'http-host' || kind === 'loopback') {
          try {
            value = new URL(url).host
          } catch {
            value = url
          }
        }
        if (isPlaceholderHost(value)) continue
        if (isIdentifierHost(value) && hasClosedAuthority(url)) continue
        const literalEnd = literalStart + match[0].length
        destinations.push({
          kind,
          value,
          file,
          line: lineNo,
          usage: classifyDestinationUsage(line, literalStart, literalEnd),
        })
      }

      for (const match of line.matchAll(SLASH_PATH)) {
        const path = match[1]
        if (path === undefined) continue
        if (isShellSwitchPath(path) || path === '/' || path.startsWith('//') || /^\/\$\{/.test(path)) {
          continue
        }
        if (isFsAbsolutePath(path)) {
          pathEscapes.push({ kind: 'absolute', value: path, file, line: lineNo })
          continue
        }
        // Same-origin HTTP routes — not shown as destinations.
      }

      for (const match of line.matchAll(HOME_ESCAPE)) {
        const value = match[1]
        if (value === undefined) continue
        pathEscapes.push({ kind: 'home', value, file, line: lineNo })
      }

      for (const match of line.matchAll(WIN_ABS)) {
        const value = match[1]
        if (value === undefined) continue
        pathEscapes.push({ kind: 'windows-abs', value, file, line: lineNo })
      }

      if (!isModulePathLine(line)) {
        for (const match of line.matchAll(TRAVERSAL)) {
          const value = match[1]
          if (value === undefined) continue
          pathEscapes.push({ kind: 'traversal', value, file, line: lineNo })
        }
      }

      if (!rangeTable) {
        for (const match of line.matchAll(IPV4_LITERAL)) {
          const ip = match[1]
          if (ip === undefined) continue
          if (isDocumentationIp(ip)) continue
          // `'10.0.0.0/8'` is a network block, not a destination — `IPV4_LITERAL`
          // captures the address and leaves the prefix outside the group. `/32`
          // is a single host and stays a destination.
          const cidr = /['"`]\d{1,3}(?:\.\d{1,3}){3}\/(\d{1,2})['"`]$/.exec(match[0])
          if (cidr !== null && isNetworkCidrTuple(ip, Number(cidr[1]))) continue
          const ipStart = match.index ?? 0
          if (nonEgress.has(lineOffset + ipStart)) continue
          destinations.push({
            kind: isLoopbackIp(ip) ? 'loopback' : 'ip',
            value: ip,
            file,
            line: lineNo,
            usage: classifyDestinationUsage(line, ipStart, ipStart + match[0].length),
          })
        }
      }

      for (const match of line.matchAll(ENV_SENSITIVE)) {
        const key = match[1]
        if (key === undefined) continue
        secretTouches.push({ kind: 'env-key', value: key, file, line: lineNo })
      }

      if (SECRET_PATH.test(line)) {
        SECRET_PATH.lastIndex = 0
        const paths = line.match(SECRET_PATH) ?? []
        // A path inside a read call is a secret read; a bare path literal is
        // only a reference. Same distinction as the credential API below.
        const kind: SecretTouchKind = SECRET_FILE_READ.test(line) ? 'read' : 'path'
        for (const p of paths) {
          secretTouches.push({ kind, value: p, file, line: lineNo })
        }
      }

      if (CREDENTIALS_IMPORT.test(line)) {
        CREDENTIALS_IMPORT.lastIndex = 0
        secretTouches.push({ kind: 'api', value: 'credential API', file, line: lineNo })
      }

      // Reading the *value* is the risky half of the credential surface;
      // holding the handle (`const c = ctx.credentials`) or asking for
      // metadata (`describe`) is disclosure, not a secret read. The red line
      // keys off this rather than off the capability chip.
      const readCalls = credentialReadCalls(line, seamAliases)
      if (readCalls.length > 0) {
        for (const call of readCalls) {
          secretTouches.push({ kind: 'read', value: call, file, line: lineNo })
        }
      }

      if (KEYCHAIN_READ.test(line)) {
        KEYCHAIN_READ.lastIndex = 0
        const calls = line.match(KEYCHAIN_READ) ?? []
        for (const call of calls) {
          secretTouches.push({ kind: 'read', value: call, file, line: lineNo })
        }
      }
      lineOffset += line.length + 1
    }
  }

  return {
    destinations: mergeDestinations(destinations),
    pathEscapes: dedupeAll(pathEscapes, p => `${p.kind}:${p.value}`),
    secretTouches: dedupeAll(secretTouches, s => `${s.kind}:${s.value}`),
  }
}

/** Fingerprint tokens for ack comparison. */
export function destinationFingerprint(destinations: DestinationFinding[]): string[] {
  // Ignore legacy same-origin HTTP routes still present in older cached reports.
  return destinations
    .filter(d => d.kind !== 'relative')
    .map(d => destinationKey(d.kind, d.value))
    .sort()
}

export function secretTouchFingerprint(secretTouches: SecretTouchFinding[]): string[] {
  return secretTouches.map(s => `${s.kind}:${s.value}`).sort()
}

export function pathEscapeFingerprint(pathEscapes: PathEscapeFinding[]): string[] {
  return pathEscapes.map(p => `${p.kind}:${p.value}`).sort()
}

/** Whether shape findings should contribute shape-based red lines. */
export function shapeRedLines(
  capabilities: import('./types.ts').Capability[],
  destinations: DestinationFinding[],
): string[] {
  const lines: string[] = []
  if (!capabilities.includes('network')) return lines

  for (const dest of destinations) {
    if (dest.kind === 'http-host'
      && !isLoopbackHost(dest.value)
      && !isPlaceholderHost(dest.value)
      && !isHarnessInternalHost(dest.value)
      && !isRfc1918Ip(dest.value)) {
      lines.push(`uses plaintext http:// to ${dest.value}`)
      break
    }
  }

  for (const dest of destinations) {
    if (dest.kind === 'ip'
      && !isLoopbackIp(dest.value)
      && !isUnspecifiedIp(dest.value)
      && !isDocumentationIp(dest.value)
      && !isRfc1918Ip(dest.value)) {
      lines.push(`uses literal IP ${dest.value} for network access`)
      break
    }
  }

  return lines
}
