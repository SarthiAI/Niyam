// Loader for the native Niyam SDK addon.
//
// A published build produced by `@napi-rs/cli` (`npm run build`) emits a
// platform-tagged binary (e.g. `niyam-sdk.darwin-arm64.node`) and, for multi-
// platform releases, a generated loader that picks the right one. This loader
// resolves the locally-built or single-platform binary by trying the common names.

const { existsSync } = require('fs')
const { join } = require('path')

const candidates = [
  'niyam-sdk.node',
  `niyam-sdk.${process.platform}-${process.arch}.node`,
  'niyam-sdk.darwin-arm64.node',
  'niyam-sdk.darwin-x64.node',
  'niyam-sdk.linux-x64-gnu.node',
  'niyam-sdk.linux-arm64-gnu.node',
  'niyam-sdk.win32-x64-msvc.node',
  'index.node',
]

let addon
for (const name of candidates) {
  const p = join(__dirname, name)
  if (existsSync(p)) {
    addon = require(p)
    break
  }
}

if (!addon) {
  throw new Error(
    'Niyam SDK native addon not found. Build it with `npm run build` (requires @napi-rs/cli).'
  )
}

module.exports = addon
