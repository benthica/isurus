const assert = require('node:assert/strict');
const fs = require('node:fs');
const mod = new WebAssembly.Module(fs.readFileSync('docs/assets/check.wasm'));
function check(src) {
  const api = new WebAssembly.Instance(mod).exports;
  const bytes = Buffer.from(src);
  new Uint8Array(api.memory.buffer, api.input(), bytes.length).set(bytes);
  const offset = api.check(bytes.length);
  const out = Buffer.from(api.memory.buffer);
  return JSON.parse(out.toString('utf8', offset, out.indexOf(0, offset)));
}
assert.ok(check(fs.readFileSync('examples/hello.yant')).ok);
assert.equal(check(fs.readFileSync('examples/bad_cap.yant')).diagnostics[0].code, 'E204_MISSING_CAPABILITY');
assert.equal(check('mod a import b').diagnostics[0].code, 'PLAYGROUND_IMPORT');
assert.equal(check('mod x fn f() -> i64 { return false }').ok, false);
console.log('4 browser checker tests passed');
