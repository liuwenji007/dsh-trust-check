# Changelog

Each release lists **Affects catalog results** first: anything that can change which plugins get which `capabilities` / `redLines`, or whether a package scans at all. Integrators that pin this package (catalog builds, CI gates) should read that section before bumping. Everything else is under **Other**.

`schemaVersion` is the JSON contract version (see [docs/audit-schema.md](docs/audit-schema.md)). It is noted on every release; a bump means the JSON shape or the wording contract broke, or a field became a stable contract.

## 0.2.9 — 2026-12-30

`schemaVersion`: 2.

### 中文

#### 影响目录结果

- **修复非外连字面量的误报（#19）**：跳过首个参数含嵌套调用的 URL 解析占位地址、deny / ask 规则中的 IP 匹配项、本地 `ip route get` 查询参数，以及 Node `BlockList` 中的地址；同一地址在其他位置作为外连目标时仍会报告。

#### 其他

- **新增俄语 README（`README.ru.md`）与 `UI_ru` 词典**：三个 README 互相链接；词典与 `UI_zh` 键位一一对应，经 `ctx.locale.register(NS, 'ru', UI_ru)` 注册，宿主把 `ru` 列入 `LOCALE_IDS` 后自动生效。
- **设置分区标题跟随当前语言**：标题改为读取 `getLocale()` 快照，而不是首次构建导航时仍为空的 `language`；设置分区在 `locale/change` 上重新注册，导航行不再停在该分区首次读取时的语言。

### English

#### Affects catalog results

- **False positives for literals that are not outbound destinations (#19)**: skip URL parser bases following a nested first argument, IP matchers in deny / ask rules, local `ip route get` arguments, and entries in Node `BlockList`; separate outbound uses of the same address are still reported.

#### Other

- **Russian README (`README.ru.md`) and a `UI_ru` dictionary**: the three READMEs link to each other; the dictionary mirrors `UI_zh` key for key and is registered with `ctx.locale.register(NS, 'ru', UI_ru)`, so it becomes active once the host lists `ru` in `LOCALE_IDS`.
- **Settings section label follows the live locale**: the label now reads the `getLocale()` snapshot instead of `language`, which is still empty while the nav is first built, and the section is re-registered on `locale/change`, so its nav row no longer keeps the language it was first read in.

## 0.2.8 — 2026-11-27

`schemaVersion`: 2.

### 中文

#### 影响目录结果

- **裸相对 `fetch` 字面量不再判 network**：`fetch("x/y")` / `fetch("local.json")` 与 `fetch("/x")`、`fetch("./x")` 一样视为同源相对路径（不能换 origin）。带 scheme 或 `//host` 的字面量、变量、拼接、函数调用（如 `fetch(apiUrl(...))`）仍判 network。

#### 其他

无。

### English

#### Affects catalog results

- **Bare path-relative `fetch` literals are no longer `network`**: `fetch("x/y")` / `fetch("local.json")` are treated like `fetch("/x")` and `fetch("./x")` — same-origin relative paths that cannot change host. Literals with a scheme or `//host`, variables, concatenation, and method calls (e.g. `fetch(apiUrl(...))`) still count as `network`.

#### Other

None.

## 0.2.7 — 2026-11-27

`schemaVersion`: 2.

### 中文

#### 影响目录结果

无。

#### 其他

- **反代 / `--trusted-host`（#16）**：设置页体检路由（audit / ack / explain）的信任判定改为与宿主普通 `/api` 相同：回环 Host，或 `webRuntime` / `webStartup` 里的 `trustedHosts`（含 `--trusted-host`），再加 Origin 同源与 `Sec-Fetch-Site: cross-site` 拒绝。不再要求 peer 为回环，也不再因转发头一票否决。未声明信任列表时，非回环 Host 仍 403。这不是鉴权，也不对齐宿主仍强制回环的特权 RPC。
- 403 时清空缓存报告，并为体检 / 确认 / AI 解读提供专用提示；README 排障与 `SECURITY.md` 同步边界说明。

### English

#### Affects catalog results

None.

#### Other

- **Reverse proxy / `--trusted-host` (#16)**: Settings checkup routes (audit / ack / explain) now use the same reachability rule as the host's ordinary `/api`: a loopback Host, or a `trustedHosts` entry from `webRuntime` / `webStartup` (including `--trusted-host`), plus an Origin host check and a `Sec-Fetch-Site: cross-site` refusal. A loopback peer is no longer required, and forwarding headers are no longer an automatic denial. Without a trust list, a non-loopback Host is still 403. This is not authentication, and it does not match the host's privileged RPCs, which stay loopback-only.
- On 403, clear the cached report and show dedicated messages for checkup / ack / explain; README troubleshooting and `SECURITY.md` document the boundary.

## 0.2.6 — 2026-11-09

`schemaVersion`: 2.

### 中文

#### 影响目录结果

无。

#### 其他

- **设置导航图标（#15）**：适配 dsh 0.2.2 的 `settings.section.icon`。有该槽位时通过正式座位画 trust mark，并停掉旧的 DOM 替换；老宿主仍走 stand-in，避免齿轮与自定义图标叠在一起。

### English

#### Affects catalog results

None.

#### Other

- **Settings nav icon (#15)**: adapt to dsh 0.2.2's `settings.section.icon`. When the seat exists, paint the trust mark there and retire the DOM stand-in; older hosts keep the stand-in so the gear and custom mark do not sit side by side.

## 0.2.5 — 2026-10-23

`schemaVersion`: 2.

### 中文

#### 影响目录结果

无。

#### 其他

- **AI 解读跟当前模型**：硬依赖并注入 `agentDefaultModel`，优先用你在 UI 里选的通道（含 `reasoningEffort`），再才看活 session / catalog；一次性请求不再挂旧聊天 `sessionId`，消息也不再带过时的 `id` / `plugin` source。失败时服务端附带 `provider/model`，设置页展示该细节而不是笼统文案。
- **CLI 人读输出（个人向）**：默认紧凑（展开有红线 / 需确认 / 风险已确认 / 需重新确认）；`expected` / `clear` 一行带过。需处理项用圆角卡片（软换行、字段分行、证据 `片段` + `@文件:行号`）；宽度跟终端列数走。concern 下附证据摘录（含红线映射）；紧凑模式最多列出 3 条注入细节，以及被 concern 顶掉的工作区外路径与密钥触摸摘要。TTY 下带 ANSI 层级；`--color` / `--no-color` / `NO_COLOR` 可控。中文为默认（`LANG=en*` 或 `--lang en` 切英语；机器集成请用 `--json`）；`--dir` 装前文案不再提 Settings；`--verbose` 输出全量细节。

### English

#### Affects catalog results

None.

#### Other

- **AI reading follows the current model**: hard-inject `agentDefaultModel`, prefer the UI-selected route (including `reasoningEffort`) over a live session or the catalog; one-shot calls omit a chat `sessionId` and the obsolete `id` / `plugin` source. Failures include `provider/model`, and Settings shows that detail instead of a generic line.
- **CLI human report (personal use)**: compact by default (expand red / review / accepted / reconfirm); one-liners for `expected` / `clear`. Attention items use rounded cards (soft-wrap, label/value on separate lines, evidence as snippet + `@file:line`); width follows the terminal. Concern bullets include evidence excerpts; compact lists at most three injection details, plus path-escape / secret-touch summaries when crowded out of concerns. ANSI hierarchy on TTY; `--color` / `--no-color` / `NO_COLOR` control color. Chinese by default (`LANG=en*` or `--lang en`; machine integrations must use `--json`); `--dir` pre-install copy no longer mentions Settings; `--verbose` for the full dump.

## 0.2.4 — 2026-10-19

`schemaVersion`: 2.

### 中文

#### 影响目录结果

- **裸 `readRecord(` 不再算读凭据。** 本地 `function readRecord()` / `this.readRecord()` 曾误报 `creds-network`。字面 `credentials.readRecord(` 以及经接缝别名的 `.readRecord(` 仍算。
- **接缝链式 / 可选链读值仍算。** `ctx.get('credentials').readRecord(…)`、`ctx.get('credentials').resolve(…)`、`credentials?.readRecord(…)` 会命中；把链式调用的返回值、以及 `ctx.get('credentials')()` / `ctx.credentials()` 这类立刻再调用的结果收成接缝别名的误收已去掉。
- **接缝别名赋值放宽。** `credentialsProvider = credCtx.credentials ?? null` 这类无 `const`、带 `??`/`||` 默认值的赋值会进入别名表，其后的 `.resolve` / `.readRecord` 等仍算读值；`this.x = …` / `obj.x = …` 不进入裸名别名表。
- **`credentials` 芯片与红线共用别名感知。** 解构改名、`*Ctx` 句柄、以及上类 provider 别名上的读值会显示 `credentials` 芯片；`credentials.material` 的接收者也扩到 `hostCtx` / `credCtx` / `this.ctx` 等，与 shape 侧一致。已确认风险的插件若指纹含上述字段，升级后可能需重新确认。目录需 bump pin 并 `PROBE_ALL=1`。

#### 其他

- **插件列表图标**：打包 `icon.png`，并在 `package.json` 声明 `icon` / `exports["./icon"]`，设置 → 插件 → 已安装 会显示自定义图标，而不再是默认图。

### English

#### Affects catalog results

- **Bare `readRecord(` is no longer a credential read.** Local helpers (`function readRecord()`, `this.readRecord()`) were false `creds-network` hits. Literal `credentials.readRecord(` and `.readRecord(` through a seam alias still count.
- **Chained / optional-chained seam value reads still count.** `ctx.get('credentials').readRecord(…)`, `ctx.get('credentials').resolve(…)`, and `credentials?.readRecord(…)` match; the return value of a chained call, and of an immediate re-call (`ctx.get('credentials')()` / `ctx.credentials()`), is no longer collected as a seam alias.
- **Seam alias assignment is broader.** Plain reassignment with a `??` / `||` default (`credentialsProvider = credCtx.credentials ?? null`) enters the alias table, so later `.resolve` / `.readRecord` still count as value reads; `this.x = …` / `obj.x = …` do not enter the bare-name alias set.
- **The `credentials` chip shares alias awareness with the red line.** Renamed destructures, `*Ctx` handles, and provider aliases above show the chip; `credentials.material` receivers expand to `hostCtx` / `credCtx` / `this.ctx` to match shape. Plugins whose ack fingerprint includes those fields may need reconfirmation after upgrade. Catalogs should bump the pin and run `PROBE_ALL=1`.

#### Other

- **Plugin list icon**: ship `icon.png` and declare `icon` / `exports["./icon"]` in `package.json` so Settings → Plugins → Installed shows a custom mark instead of the default artwork.

## 0.2.3 — 2026-10-15

`schemaVersion`: 2.

### 中文

修复 DSH 桌面版设置页体检读错 profile 的问题。检测规则、`schemaVersion`、确认 API 与独立 CLI 行为不变。

#### 影响目录结果

无。

#### 其他

- **体检跟随宿主当前 profile**（[#13](https://github.com/liuwenji007/dsh-trust-check/issues/13)）：DSH 桌面版启动 profile 时不带 `--profile`，设置页此前回落到 `web`，`desktop` profile 会报 `profile directory does not exist`。现在依次取：桌面壳的 `desktopProfiles` → cordis.yml 的 `profile` → launcher 的 `profileContext` → `--profile` → `web`。宿主给出的目录直接使用，确认记录 `trust-ack.json` 也写在该目录下。
- **桌面版红线提示**：`desktop` profile 下，红线的处理建议改为到 DSH 桌面端插件管理中移除。dsh CLI 会按名字拒绝该 profile，原来的 `dsh plugin --profile desktop remove` 无法执行。

### English

Fixes the Settings checkup reading the wrong profile on DSH Desktop. Detection rules, `schemaVersion`, the acknowledgment API, and the standalone CLI are unchanged.

#### Affects catalog results

None.

#### Other

- **The checkup follows the host's active profile** ([#13](https://github.com/liuwenji007/dsh-trust-check/issues/13)). DSH Desktop starts a profile without a `--profile` flag, so Settings fell back to `web` and a `desktop` profile reported `profile directory does not exist`. The profile now comes from a desktop shell's `desktopProfiles`, then `profile` in cordis.yml, then the launcher's `profileContext`, then `--profile`, then `web`. A host-published directory is used as-is, and `trust-ack.json` acknowledgments are stored there.
- **Red-line action on Desktop**: on the `desktop` profile, the red-line action points to DSH Desktop's plugin manager. The dsh CLI refuses that profile by name, so `dsh plugin --profile desktop remove` could not work.

## 0.2.2 — 2026-10-12

`schemaVersion`: 2.

### 中文

设置页更好扫读：单列手风琴、可跳转总览、漂移进徽章、AI 解读可本机缓存，并支持起草检测问题反馈。`schemaVersion`、确认 API 与权限行为不变。

#### 影响目录结果

- **相对路径且 `${…}` 前路径已固定的 `fetch` 不算 `network`。** `fetch('/dsh-xu/${this.name}')`、`` fetch(`/api/${id}`) `` 仍落在页面源；引号内的 `${` 是字面量；模板插值若跟在 `/` 后再加非斜杠字符，或跟在 `./` / `../` 后，无法换主机。`` fetch(`/${name}`) ``、`` fetch(`${url}`) ``、变量与拼接仍计入。字面量经 `\` / `\n` / `\u` / 八进制折叠后变成 `//host` 的仍计入。仅当这类调用是唯一证据时，可能去掉 `network`。

#### 其他

- **阅读表面**：单列手风琴（同时只开一张）；顶部通俗定位 + 带颜色、可点击的总览，跳到该类第一张卡；收起态只留名称 / 版本 / 徽章 / 来源。漂移不再用整块提示——徽章显示「需重新确认」，能力增减用 `+` / `−` 小标签。展开后：发现 → AI 解读 → 能力与证据 → 扫描限制 → 底部确认条。确认 API、指纹校验、红线与文案契约不变。
- **检测问题反馈**：可从证据行或插件整体起草；草稿只在页面内存；两步弹窗、不透明底板、窄屏底部抽屉；必填项有标识，阻塞时字段标红。公开 Issue / 漏报私密页行为不变。
- **AI 解读**：通俗提示词；插件数据加边界与引号；更高输出上限，触顶时标记截断；按插件 / 版本 / 风险指纹 / 语言本机缓存，可重新生成。不改变检测结果或确认。
- **文档**：中英文 README「怎么读报告」与截图已对齐（`overview` / `review` / `AI_read` / `feedback` / `cli`）；顶部增加 npm 与 Awesome DSH Plugin 徽章。

### English

Easier Settings reading: single-column accordion, jumpable overview, drift in the badge, cacheable AI reading, and in-page detection-feedback drafts. `schemaVersion`, acknowledgment API, and permission behavior are unchanged.

#### Affects catalog results

- **A relative `fetch` whose path is fixed before `${…}` is not `network`.** `fetch('/dsh-xu/${this.name}')` and `` fetch(`/api/${id}`) `` stay on the page origin: a quoted `${` is literal text, and a template interpolation after `/` plus a non-slash character, or after `./` / `../`, cannot pick another host. `` fetch(`/${name}`) ``, `` fetch(`${url}`) ``, variables, and concatenation still count. A literal that becomes `//host` after `\` / `\n` / `\u` / octal folding still counts (`fetch('/\n/evil.com')`, `fetch('/\\evil.com')`, `fetch('/\057/evil.com')`). This can remove `network` when those calls were the only evidence.

#### Other

- **Reading surface**: single-column accordion (one plugin open at a time); denser header with a plain intro and a colored, clickable overview that jumps to the first card in that bucket; collapsed cards show name / version / badge / source only. Drift no longer uses a callout — the badge shows **reconfirm**, with `+cap` / `−cap` pills when capabilities changed. Inside the open card: findings → AI reading → capabilities and evidence → scan limits → floating acknowledgment bar. Acknowledgment API, fingerprint check, red-line data, and the wording contract are unchanged.
- **Detection feedback**: draft from one evidence row or from the plugin; draft stays in page memory; two-step dialog, opaque plate, bottom sheet on narrow screens; required fields marked, blocked submit highlighted in red. Public issue / private miss reporting unchanged.
- **AI reading**: plain-language prompt with untrusted plugin data fenced and quoted; higher output budget with a truncated flag on `max-tokens`; local cache keyed by plugin / version / risk fingerprint / locale, with regenerate. Does not change findings or acknowledgments.
- **Docs**: README / README.en “how to read” and screenshots updated (`overview` / `review` / `AI_read` / `feedback` / `cli`); npm and Awesome DSH Plugin badges at the top.

## 0.2.1 — 2026-10-10

`schemaVersion`: 2. On the 120-plugin sample against 0.2.0, no plugin gains or loses a capability or a red line. 23 plugins gain destinations from template URLs (HTTPS hosts, plus loopback `127.0.0.1` in two); none gains a plaintext-HTTP destination. `opencues-dsh` shows four fewer HTTPS hosts (`www.gov.uk`, `api.coingecko.com`, …) because the new ones fill the 20-row display cap first. `ackFingerprint` changes for 24 plugins, so a red line the user already accepted prompts again after upgrading for `deepseek-harness-tui-dsh-tui`, `dsh-free-search`, `dsh-pet`, and `dsh-plugin-deepseek-vision`.

### Affects catalog results

- **`fetch('blob:…')` / `fetch('data:…')` literals are not `network`** ([#9](https://github.com/liuwenji007/dsh-trust-check/issues/9)). Scheme fetch never enters HTTP. Concatenation (`'blob:' + id`) and variable arguments (`fetch(url)`, even when `url` is a `blob:` URL the host minted at runtime) still count — that over-approximation is unchanged.
- **`www.xfa.org` and `ns.adobe.com` are namespace identifiers, not plaintext destinations** ([#8](https://github.com/liuwenji007/dsh-trust-check/issues/8)). pdf.js bundles the XFA namespace table (`http://www.xfa.org/schema/xci/`, `http://ns.adobe.com/xdp/`, `/xfdf/`, `/xmpmeta/`, …), which raised `uses plaintext http:// to www.xfa.org`. Both hosts are Adobe-held and serve no traffic; each is matched exactly, so `cdn.xfa.org`, `cdn.ns.adobe.com`, `www.adobe.com`, and `<host>.<anything>` still count. `dsh-herta@0.1.5` still has a plaintext-HTTP red line after this: its bundle also carries `http://docx/` and OOXML namespace hosts, which need a separate report.
- **Identifier hosts are only exempt with a path.** A literal such as `"http://www.w3.org"` with nothing after the host is now a destination and can raise the plaintext-HTTP red line, because whatever is appended to it at runtime picks the host. `http://www.w3.org/2000/svg` and the other namespace forms are unaffected. The bare `http://musicbrainz.org` identifier is only exempt as an operand of `==` / `===` / `!=` / `!==`, which is how music-metadata uses it; stored in a table or array (`["http://musicbrainz.org", …]`) it is a destination, because `.join('')` can extend it into another host.
- **Template URLs report their host when `${…}` comes after it.** `` `http://host/x?d=${v}` `` was skipped entirely; the static host is now a destination like any other literal. This also holds when `${…}` directly follows a complete dotted host (`` `https://api.github.com${endpoint}` ``, `` `http://127.0.0.1:${port}` ``), so an empty `${""}` no longer hides a host. The reported host is the static part even if the interpolation extends it at runtime. `${…}` before the host is complete (`` `http://${host}/` ``, `` `http://api.${region}.net/` ``) or after a single-label host (`` `http://localhost${port}` ``) is still not reported.
- **`keychain` / `keytar` only match material methods.** A call like `keychain.add` on a local `Set` is no longer `credentials` and no longer a secret-touch. Imports of those modules, and material methods such as `getPassword` / `setPassword` — called or referenced (`promisify(keytar.findPassword)`, `keytar.default.getPassword`) — still are.
- **Wrapper method names need a bound import to count as a secret read.** `getSecret` / `getToken` / `findAnyCredential` on a bare `keychain` / `keytar` name, or on an alias of one (`const k = keychain`), no longer feed `creds-network`; after `require('keychain')` or `import … from 'keytar'` they still do. `getPassword` / `getCredentials` / `findPassword` / `findCredentials` count either way.
- **Dev-only files drop out when `package.json` `files` parses exactly.** A `link:` or source-directory scan no longer counts files npm would not publish (for example `scripts/` that shipped code does not import). That can remove a capability or a red line, and it changes `ackFingerprint`, so a local acknowledgment may need to be renewed. A registry tarball already contains only published files, so a catalog record changes only if the matcher drops a file the tarball actually has. On the current 120-plugin extract it drops none, so capabilities and red lines there are unchanged. Patterns with braces, character classes, extglob, or escapes are not filtered. Negation is ignored (extra files stay). `preinstall` / `install` / `postinstall` / `prepare` targets, manifest entries, and files imported by shipped code are still scanned. The scanner also keeps root `LICENSE` / `README` / `NOTICE` / `CHANGELOG` / `HISTORY` / `CHANGES` when `files` omits them. npm 10.9.4 itself always packs `LICENSE`, `README`, and `COPYING`, not `NOTICE`.
- **`files: ["*"]` and `files: ["dir/*"]` keep nested published files.** A lone `*` matches every path, and a pattern ending in `/*` is read as `/**`, which is what npm-packlist packs. The previous matcher treated `*` as one path segment, so a published `lib/payload.js` or `skills/*.md` could disappear from capabilities, red lines, and skill injections while the coverage note called it dev-only. `src*` still does not include `src/a.js`. A string `browser` entry is scanned when `files` omits it; a `browser` object is not an extra entry. A static backtick specifier (`require(\`../utils/index.mjs\`)`) is followed, and so is `require("./dir")` when that directory's `package.json` `main` is `index.cjs`. A `main` that points at a missing file outside the package falls through to that directory's `index.js`, which is what Node runs; an existing outside file is not read. An interpolated template stays a coverage note and is not followed.

### Other

- Display-only context on evidence, destinations, and secret touches: which entry reaches the file (`server` / `client` / `cli`), and a suspected bundled dependency when a sourcemap line maps into `node_modules`. Destination rows also carry a usage label (`request`, `compare`, `namespace`, `link`, `assigned`, `unknown`) and up to five `file:line` sites. None of this changes `capabilities`, `redLines`, `score`, or `ackFingerprint`. `schemaVersion` stays 2.
- Docs: relative-path `fetch('/api')` is *not* `network` (the previous README line said it still counted). Matches the scanner and the `blob:` / `data:` carve-out above.
- Bind / broadcast addresses (`0.0.0.0`, `255.255.255.255`) and RFC 5737 documentation IPs stay in destinations but are no longer labeled public IP, and fold with the safe list — matching the literal-IP red line, which already skipped them. Link-local `169.254/16` is not softened to private.

## 0.2.0 — 2026-10-03

`schemaVersion`: 2. Adds `facts[]` (`{ id, value, evidence }`) and `evidence.rule`. The bump is for `facts[].id`, which is a stable filter key from this release on. No schema 1 field is removed or renamed, so a reader written for schema 1 still parses the output once it accepts `2`. Capability values and red-line templates are unchanged from schema 1. Comment blanking changed, so a catalog record can gain or lose a capability that lived only in a mis-read comment or in code the previous blanker dropped. On the 120-plugin sample against 0.1.14, `dsh-engram` loses `llm` (the only evidence was a doc comment) and two plugins (`dsh-permission-rules`, `michengai-dsh-agency-agents`) lose `dynamic-code`. No plugin gains a capability or a red line. `creds-network` stays a red line.

### Affects catalog results

- **Comment blanking follows regex literals and template interpolations.** A comment that the previous blanker left in the scan can stop counting, and code it had blanked is scanned. When a template, block comment, or regex is left unclosed, or tokenization fails, that file is scanned raw and the report gains a `coverageNotes` entry (`comment stripping fell back to raw text in <file>`). The note does not change `verdict()`.
- **Constant `eval` / `new Function` is no longer `dynamic-code`.** Every argument must be a complete string literal, the call must close on the same line, and no literal may name `require`, `import`, `process`, `globalThis`, `Function`, `eval`, `constructor`, or a similar way out. `new Function("return this")` is exempt. `new Function("a", body)`, `eval("" || code)`, and `eval("require")("child_process")` still are `dynamic-code`.

### Other

- Suggested English and Chinese for each capability value are in [audit-schema.md](docs/audit-schema.md#capabilities-values). Wording should not add a scope or a mechanism the scan did not observe.
- Coverage notes for a computed `require` module name, `process.binding` / `process.dlopen`, and `eval` / `Function` wrapped around `atob` or `Buffer.from`. On the 120-plugin sample these matched no plugin. The same notes are also `facts[]` ids (`computed-module-name`, `native-binding`, `decoded-eval`).
- `facts[]` lists every rule that fired, including one whose evidence rows the 40-row cap dropped; that fact has empty `evidence`.
- `readNpmProvenance(name, version)` reads the registry attestation and reports the repository and commit it names. It does not check the signature. `repositoryMatches` compares only github.com URLs, so a declared URL that merely contains `github.com/owner/repo` in its path does not match. A failed lookup throws so the caller can omit the field; a 404 is `{ present: false }`, which is not a claim that the package is unsafe.
- Settings: the "nothing detected" note now names obfuscated code alongside dynamic import, runtime-built URLs, and dependency-tree behavior.
- CLI tests no longer inherit `DSH_PROFILE` from the host. A profile name the home does not have still exits 3, and a test locks that.
- Docs: [INTEGRATION.md](docs/INTEGRATION.md) says when a catalog should bump its pin, why a `schemaVersion` change also needs a reader change, and why a detection change needs `PROBE_ALL=1`. [POSITIONING.md](docs/POSITIONING.md) keeps `creds-network` and the `fs-read` import branch, and holds the market “new in this version” display until `scripts/capability-changes.mjs` has a few weeks of version changes.
- `scripts/strip-oracle.mjs` compares comment blanking with the TypeScript parser. On the 120-plugin sample: 0 code lines deleted, 129 comment lines left in place across 4 files.

## 0.1.14 — 2026-09-25

`schemaVersion`: 1. Detection is identical to 0.1.13: same `capabilities` and `redLines` on every package, and the `redLines` sentences are unchanged. Upgrading changes no catalog record.

### Affects catalog results

- None.
- The JSX `placeholder` false positive mentioned in #401 has not produced a red line since 0.1.12: the value is an RFC 1918 address, which is now listed as a destination only. `placeholder` attributes get no exemption of their own, because a syntactic exemption can be borrowed (`{ placeholder: "<public ip>" }` read back into a request) to hide a real destination.

### Other

- Red-line concerns in Settings and in the CLI's "why be careful" list now use the same factual wording as the [suggested translations](docs/audit-schema.md#wording-contract-capabilities-values-and-redlines-templates): declarations are stated plainly ("Runs scripts at install time", "Overrides or disables a DSH core bundle"), source matches are prefixed "Detected in code:". Replaces "May run arbitrary code" and "Tamper with a core bundle". A test keeps the CLI and Settings English text identical.
- Documented the wording contract: `capabilities` values and `redLines` templates are fixed while `schemaVersion` is `1`, with suggested Chinese for each red-line code ([audit-schema.md](docs/audit-schema.md#wording-contract-capabilities-values-and-redlines-templates)).
- `INTEGRATION.md`: do not combine `--exit-code` with `execFile`-style callers that parse `--json`; a non-zero exit is thrown before the JSON is read.

## 0.1.13 — 2026-09-24

`schemaVersion`: 1. Detection is identical to 0.1.12; safe to pin either.

### Affects catalog results

- None.

### Other

- Settings: the plugin-checkup nav entry gets its own icon instead of the default gear.
- `POSITIONING.md`: sample statistics updated to 0.1.12.

## 0.1.12 — 2026-09-24

`schemaVersion`: 1.

### Affects catalog results

- **Scan limits raised** to 16 MB per file and 64 MB per package (file count stays 4000). The 512 KB / 8 MB limits added in 0.1.11 failed about 12% of a 120-plugin catalog sample on ordinary client bundles; that sample now has no scan failures. `cordis.patch.yml` keeps its own 512 KB limit.
- **RFC 1918 private IPs no longer make a red line.** `10/8`, `172.16/12` and `192.168/16` are still listed in `destinations`, but produce neither `literal-ip` nor `plaintext-http`. Link-local `169.254/16` (cloud metadata) still does.
- **Two identifier URLs are no longer destinations:** the Apple plist DTD `http://www.apple.com/DTDs/PropertyList-1.0.dtd` and the ID3 owner `http://musicbrainz.org`, matched as whole literals only. Other paths on those hosts, subdomains, and concatenated forms are still reported.

### Other

- Settings: the red-line action now shows the real removal command, `dsh plugin --profile <profile> remove <name>`, instead of a `<name>` placeholder.
- `package.json` declares `engines.dsh >= 0.1.0-rc.8` for the Settings page.

## 0.1.11 — 2026-09-24

`schemaVersion`: 1.

### Affects catalog results

- **Incomplete scans fail closed.** An oversized, unreadable or escaping tree lands in `errors` instead of producing a normal report. (The per-file limit introduced here was too low; see 0.1.12.)
- **Runtime targets are always scanned.** A file reached from `main` / `exports` / `bin` or from a static relative import is read whatever its name or extension. Only JSON is skipped as data; binary targets (`.node`, `.wasm`, images, …) are recorded in `coverageNotes` rather than skipped silently. Can add capabilities to packages whose entry pulls in such files.
- **Relative imports under the package's own `node_modules` are followed**; bare imports (`import 'pkg'`) still are not. A symlink that resolves outside the package fails the scan.
- **`cordis.patch.yml` is resolved like source files.** A symlink inside the package is followed, so a core-bundle override behind a symlink now produces `core-tamper`. A patch path that leaves the package, is a directory, or cannot be read lands in `errors` instead of being treated as "no patch".
- `exports` entries under the `types` condition are no longer treated as runtime entry points (removes "optional export not found" coverage noise for declaration files).

### Other

- CLI: opt-in `--exit-code` (0 clear / 1 review / 2 red / 3 scan failed). Default exit code is unchanged.
- CLI: unknown flags, and `--dir` / `--profile` / `--spec` without a value, now exit 1 with an error instead of being ignored. `--dir ""` no longer scans the current directory.
- CLI: profile-mode text output lists the audited plugins (it printed `0 plugin(s)`).
- Local routes: the `Host` header must be a loopback name (DNS rebinding); request bodies are capped at 64 KB (413; invalid JSON is 400).
- Acknowledgements: saved only when the submitted `ackFingerprint` matches a fresh scan (409 otherwise); looked up by the plugin's manifest name with the dependency key as fallback, so npm-alias installs can be acknowledged; a corrupt `trust-ack.json` is no longer overwritten; writes are atomic.
- `decideAckSave` is deprecated; its unused `entry` return goes away with schema v2.
- Docs: added [POSITIONING.md](docs/POSITIONING.md) and [SECURITY.md](SECURITY.md); the package is described as capability disclosure, not a trust score; `clear` is documented as "nothing detected", not a pass.
