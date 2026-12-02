// Regenerate the README screenshots from a fresh `arl demo` run.
//   arl demo -o out/demo -q
//   npm install playwright@1 && npx playwright install chromium   (once)
//   node scripts/screenshots.cjs out/demo docs/img
const { chromium } = require('playwright');
const path = require('node:path');

(async () => {

const [demo = 'out/demo', outDir = 'docs/img'] = process.argv.slice(2);
const url = (f) => 'file://' + path.resolve(demo, f);
const browser = await chromium.launch(process.env.CHROMIUM_PATH ? { executablePath: process.env.CHROMIUM_PATH } : {});
const page = await browser.newPage({ viewport: { width: 1200, height: 900 }, deviceScaleFactor: 2, colorScheme: 'light' });

await page.goto(url('customer_support.html'));
await page.waitForTimeout(800);
await (await page.$('.graph-shell')).screenshot({ path: path.join(outDir, 'blast-radius.png') });
await page.click('button[data-g="after"]');
await page.waitForTimeout(500);
await (await page.$('.graph-shell')).screenshot({ path: path.join(outDir, 'blast-radius-mitigated.png') });

await page.goto(url('inject.html'));
await page.waitForTimeout(500);
await (await page.$('.heat-wrap')).screenshot({ path: path.join(outDir, 'injection-heatmap.png') });
await browser.close();
console.log('wrote', outDir);
})();
