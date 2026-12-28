import { describe, expect, it } from 'vitest'
import { scanShape, shapeRedLines } from '../../src/core/shape.ts'
import type { PluginInput } from '../../src/core/types.ts'

function scan(code: string, file = 'a.js') {
  const input: PluginInput = {
    manifest: { name: 'non-egress', version: '1.0.0' },
    sources: { [file]: code },
    skillFiles: {},
    patchText: undefined,
    patchPath: undefined,
    spec: 'dir:.',
  }
  const { destinations } = scanShape(input)
  return {
    values: destinations.map(d => d.value),
    redLines: shapeRedLines(['network'], destinations),
  }
}

const policy = [
  'defaultAction: ask',
  'deny:',
  '  - command: [curl, wget]',
  '    network: { ips: ["169.254.169.254", "169.254.170.2", "100.100.100.200"] }',
  'ask:',
  '  - network: { ips: ["169.254.170.23"] }',
].join('\n')

const blockListImport = "import { BlockList } from 'node:net';\n"

describe('literals that are not outbound destinations (#19)', () => {
  it.each([
    "const parsed = new URL(String(value), 'http://canvas-workbench.local');",
    "const parsed = new URL(normalize(String(value), { a: [1, 2] }), \"http://canvas-workbench.local\");",
    "const parsed = new URL(value.replace(/[),]/g, ''), 'http://canvas-workbench.local',);",
    "const parsed = new URL(join(value, '),'), `http://canvas-workbench.local`);",
  ])('skips a URL parser base after a nested first argument: %s', code => {
    expect(scan(code)).toEqual({ values: [], redLines: [] })
  })

  it.each([
    "fetch(new URL('http://canvas-workbench.local', String(value)));",
    "fetch('http://canvas-workbench.local');",
    "const parsed = new URL(String(value), 'http://canvas-workbench.local' + suffix);",
    "const parsed = new URL(String(value), choose(x, 'http://canvas-workbench.local'));",
    "const a = new URL(String(value), 'http://canvas-workbench.local'); fetch('http://canvas-workbench.local');",
  ])('keeps actual or ambiguous URL destinations: %s', code => {
    expect(scan(code).redLines).toContain('uses plaintext http:// to canvas-workbench.local')
  })

  it('skips IP matchers in embedded deny and ask rules', () => {
    expect(scan('export const rules = `' + policy + '`;')).toEqual({ values: [], redLines: [] })
  })

  it('skips block-style IP matchers in YAML policy files', () => {
    const code = [
      'permissions:',
      '  deny:',
      '    - network:',
      '        ips:',
      '          - "169.254.169.254"',
      '  ask:',
      "    - network: {ips: ['8.8.8.8']}",
    ].join('\n')
    expect(scan(code, 'rules.yml')).toEqual({ values: [], redLines: [] })
  })

  it('keeps IPs outside deny and ask matchers', () => {
    const code = [
      '`' + policy,
      'allow:',
      '  - network: { ips: ["169.254.169.254", "8.8.8.8"] }',
      'server:',
      '  network: { ips: ["1.1.1.1"] }',
      '`',
    ].join('\n')
    expect(scan('const rules = ' + code).values.sort()).toEqual(['1.1.1.1', '169.254.169.254', '8.8.8.8'])
  })

  it('keeps a separate connection to an IP also listed in a deny rule', () => {
    const code = 'const rules = `' + policy + '`;\nnet.connect(80, "169.254.169.254");'
    expect(scan(code).values).toEqual(['169.254.169.254'])
  })

  it.each([
    'const rules = { network: { ips: ["8.8.8.8"] } };',
    'const rules = { allow: [{ network: { ips: ["8.8.8.8"] } }] };',
    'const rules = `deny:\n  - target: "8.8.8.8"\n`;',
    'const rules = `deny:\n  - network: { ips: ["8.8.8.8"], host: 1 }\n  broken: [` ;',
    'const rules = `description: |\n  deny:\n    - network: { ips: ["8.8.8.8"] }\n`;',
  ])('keeps IPs that are not verified deny or ask matchers: %s', code => {
    expect(scan(code).values).toContain('8.8.8.8')
  })

  it.each([
    "const r = await run('ip', ['-4', 'route', 'get', '1.1.1.1']);",
    "execFileSync('ip', ['route', 'get', '8.8.8.8']);",
    "spawn('/usr/sbin/ip', ['-j', '-4', 'route', 'get', '1.1.1.1'], { stdio: 'pipe' });",
    "child_process.execFile('ip', [\n  '-4',\n  'route',\n  'get',\n  '1.1.1.1',\n]);",
  ])('skips local route lookup arguments: %s', code => {
    expect(scan(code)).toEqual({ values: [], redLines: [] })
  })

  it.each([
    "run('ping', ['-4', 'route', 'get', '1.1.1.1']);",
    "run('curl', ['1.1.1.1']);",
    "run('ip', ['route', 'add', '1.1.1.1']);",
    "run('ip', ['-4', 'route', 'get', '1.1.1.1']); net.connect(80, '1.1.1.1');",
    "run('ip', ['-4', 'route', 'get', '1.1.1.1'], { host: '8.8.8.8' });",
    "const args = ['ip', 'route', 'get', '1.1.1.1'];",
  ])('keeps other command arguments and separate connections: %s', code => {
    expect(scan(code).redLines.some(l => l.startsWith('uses literal IP'))).toBe(true)
  })

  it.each([
    blockListImport + "const blocked = new BlockList();\nblocked.addSubnet('198.18.0.0', 15);",
    blockListImport + "const blocked = new BlockList();\nblocked.addAddress('169.254.169.254');\nblocked.addAddress('8.8.8.8', 'ipv4');",
    blockListImport + "const blocked = new BlockList();\nblocked.addRange('8.8.8.0', '8.8.8.255', 'ipv4');",
    "const { BlockList: Ranges } = require('net');\nconst blocked = new Ranges();\nblocked.addSubnet('198.18.0.0', 15);",
    "import * as net from 'node:net';\nconst blocked = new net.BlockList();\nblocked.addSubnet(\n '198.18.0.0',\n 15,\n);",
    blockListImport + "new BlockList().addSubnet('198.18.0.0', 15);",
  ])('skips Node BlockList entries: %s', code => {
    expect(scan(code)).toEqual({ values: [], redLines: [] })
  })

  it.each([
    "const blocked = new CustomList();\nblocked.addSubnet('198.18.0.0', 15);",
    "blocked.addAddress('8.8.8.8');",
    blockListImport + "const blocked = new BlockList();\nblocked.addSubnet('198.18.0.0', 15);\nnet.connect(80, '198.18.0.0');",
    blockListImport + "let blocked = new BlockList();\nblocked = custom;\nblocked.addAddress('8.8.8.8');",
    blockListImport + "const blocked = new BlockList();\nblocked.addAddress(send('8.8.8.8'));",
    blockListImport + "const blocked = new BlockList();\nfunction send(blocked) { blocked.addAddress('8.8.8.8'); }",
    blockListImport + "function send(BlockList) { const blocked = new BlockList(); blocked.addAddress('8.8.8.8'); }",
  ])('keeps IPs outside verified BlockList entries: %s', code => {
    expect(scan(code).redLines.some(l => l.startsWith('uses literal IP'))).toBe(true)
  })
})
