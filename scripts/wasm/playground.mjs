// One offline HTML file, including both the JS bindings and the real SDK binary.
import {readFileSync, writeFileSync} from 'node:fs';

const read = path => readFileSync(path, 'utf8');
const esm = text => 'data:text/javascript;base64,' + Buffer.from(text).toString('base64');
const {name, version} = JSON.parse(read('npm/kernel/package.json'));
const archive = name.slice(1).replace('/', '-') + '-' + version + '.tgz';
const glue = esm(read('npm/kernel/dist/latch_wasm.js'));
const sdk = esm(read('npm/kernel/index.js').replace('./dist/latch_wasm.js', glue));
const wasm = readFileSync('npm/kernel/dist/latch_wasm_bg.wasm').toString('base64');
const app = read('site/playground/app.js')
  .replace(name, () => sdk)
  .replace('WASM_BASE64', wasm);
const page = read('site/playground/template.html')
  .replace('SDK_ARCHIVE', archive)
  .replace('/* CSS */', () => read('site/playground/style.css'))
  .replace('/* APP */', () => app);
writeFileSync('site/playground.html', page);
console.log('Built site/playground.html');
