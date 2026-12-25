import { build } from 'esbuild';
import { getQuickJS, shouldInterruptAfterDeadline } from 'quickjs-emscripten';
import ts from 'typescript';
import { createHash } from 'node:crypto';
import { readFile, mkdir, writeFile } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';
import assert from 'node:assert/strict';

const root = new URL('../', import.meta.url);
const file = (name) => new URL(name, root);
const read = async (name) => (await readFile(file(name), 'utf8')).replace(/\r\n?/g, '\n');

// No external modules in NodeGet. Metafile imports alone would miss import(variable).
function checkStandalone(source, name) {
  const script = ts.createSourceFile(name, source, ts.ScriptTarget.ES2022, true, ts.ScriptKind.JS);
  const visit = (n) => {
    if (ts.isImportDeclaration(n) || (ts.isExportDeclaration(n) && n.moduleSpecifier)
        || (ts.isCallExpression(n) && (n.expression.kind === ts.SyntaxKind.ImportKeyword
          || (ts.isIdentifier(n.expression) && ['require', '__require'].includes(n.expression.text))))) {
      throw new Error(name + ': runtime module loading is unsupported');
    }
    ts.forEachChild(n, visit);
  };
  visit(script);
}

const [template, style, browserScript] = await Promise.all(['src/ui/index.html', 'src/ui/styles.css', 'src/ui/client.js'].map(read));
checkStandalone(browserScript, 'client.js');
const slots = { LG_STYLE: ['style', style], LG_SCRIPT: ['script', browserScript] };
let html = template;
for (const [slot, [tag, source]] of Object.entries(slots)) {
  const marker = '<!--' + slot + '-->';
  assert.equal(html.split(marker).length, 2, 'Expected exactly one ' + marker);
  assert(!new RegExp('</' + tag + '(?:[\\s/>]|$)', 'i').test(source), 'Unexpected closing ' + tag + ' tag in source');
  html = html.replace(marker, () => '<' + tag + '>' + source + '</' + tag + '>');
}
const digest = (s) => "'sha256-" + createHash('sha256').update(s).digest('base64') + "'";
const csp = ["default-src 'none'", 'script-src ' + digest(browserScript),
  "style-src " + digest(style) + " https://fonts.googleapis.com",
  "font-src 'self' https://fonts.gstatic.com",
  "img-src 'self' data:", "connect-src 'self'", "base-uri 'none'", "form-action 'none'"].join('; ');
// NodeGet 0.6.0 strips a header CSP. Enforce these directives in the document
// before loading either inline asset. frame-ancestors must be set by the proxy.
assert.equal(html.split('<!--LG_CSP-->').length, 2);
html = html.replace('<!--LG_CSP-->', '<meta http-equiv="Content-Security-Policy" content="' + csp + '">');

// MIT requires preserving this notice even when the bundled Worker is distributed alone.
const hashLicense = await read('node_modules/@noble/hashes/LICENSE');
assert(!hashLicense.includes('*/'));
const bundled = await build({
  banner: { js: '/*! @noble/hashes 1.8.0\n' + hashLicense + '\n*/' },
  absWorkingDir: fileURLToPath(root), entryPoints: ['src/worker.ts'], outfile: 'dist/worker.js',
  bundle: true, minify: false, format: 'esm', platform: 'browser', target: 'es2022',
  charset: 'utf8', sourcemap: false, splitting: false, write: false, metafile: true, logLevel: 'silent',
  define: { __LG_HTML__: JSON.stringify(html) }
});
assert.equal(bundled.warnings.length, 0, JSON.stringify(bundled.warnings));
assert.equal(bundled.outputFiles.length, 1, 'Expected one JS file');
const [output] = Object.values(bundled.metafile.outputs);
assert.deepEqual(output.imports, [], 'External dependencies are not supported');
const workerCode = bundled.outputFiles[0].text;
checkStandalone(workerCode, 'worker.js');

// Parse, link and evaluate the exact ESM bytes in actual QuickJS (no Node/LLRT mocks).
// Imports have no loader; no NodeGet token, host globals or network are exposed.
const qjs = await getQuickJS();
const vm = qjs.newContext();
try {
  vm.runtime.setMemoryLimit(8 * 1024 * 1024);
  vm.runtime.setMaxStackSize(1024 * 1024);
  vm.runtime.setInterruptHandler(shouldInterruptAfterDeadline(Date.now() + 2000));
  const exports = vm.unwrapResult(vm.evalCode(workerCode, 'worker.js', { type: 'module' }));
  try {
    const handlers = vm.getProp(exports, 'default');
    try {
      for (const name of ['onRoute', 'onCall']) {
        const handle = vm.getProp(handlers, name);
        try { assert.equal(vm.typeof(handle), 'function', 'Missing ' + name); } finally { handle.dispose(); }
      }
    } finally { handlers.dispose(); }
  } finally { exports.dispose(); }
} finally { vm.dispose(); }

await mkdir(file('dist/'), { recursive: true });
await writeFile(file('dist/worker.js'), workerCode);
console.log('dist/worker.js: ' + Buffer.byteLength(workerCode) + ' bytes; standalone ESM / QuickJS OK');
