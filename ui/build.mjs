import { build } from 'esbuild';
import { readFileSync, writeFileSync } from 'node:fs';
const reviewOutput = process.argv[2] === '--review-output' ? process.argv[3] : undefined;
if (process.argv.length > 2 && (!reviewOutput || process.argv.length !== 4)) throw Error('Expected --review-output PATH');
for (const name of reviewOutput ? ['native-review'] : ['card', 'host-probe', 'native-review']) {
  const result = await build({ entryPoints: [`src/${name}.ts`], bundle: true, format: 'esm', minify: true, write: false });
  const js = result.outputFiles[0].text;
  if (!reviewOutput) writeFileSync(`dist/${name}.js`, js);
  const script = js.replaceAll('</script', '<\\/script');
  const html = readFileSync(`${name}.html`, 'utf8').replace('<!-- APPROVAL_SCRIPT -->', () => `<script type="module">${script}</script>`);
  if (reviewOutput) {
    writeFileSync(reviewOutput, html, { flag: 'wx' });
    continue;
  }
  writeFileSync(`dist/${name}.html`, html);
  if (name === 'native-review') writeFileSync('../preview/approval.html', html);
}
