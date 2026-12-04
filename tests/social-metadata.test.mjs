import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, statSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const root = fileURLToPath(new URL('../', import.meta.url));
const read = (rel) => readFileSync(path.join(root, rel), 'utf8');
const imageUrl = 'https://aariv.xyz/capgate/docs/og-preview.png';

function metaTags(html, key) {
  return [...html.matchAll(/<meta\s[^>]*>/gi)].filter((tag) => {
    const attrs = Object.fromEntries(
      [...tag[0].matchAll(/([a-z:-]+)="([^"]*)"/gi)].map((m) => [m[1].toLowerCase(), m[2]])
    );
    return attrs.property === key || attrs.name === key;
  }).map((tag) => tag[0].match(/content="([^"]*)"/i)[1]);
}

test('social preview metadata points at one absolute committed 1200 by 630 PNG', () => {
  const html = read('index.html');
  assert.deepEqual(metaTags(html, 'og:image'), [imageUrl]);
  assert.deepEqual(metaTags(html, 'twitter:image'), [imageUrl]);
  assert.deepEqual(metaTags(html, 'twitter:card'), ['summary_large_image']);
  assert.deepEqual(metaTags(html, 'og:image:width'), ['1200']);
  assert.deepEqual(metaTags(html, 'og:image:height'), ['630']);
  assert.deepEqual(metaTags(html, 'og:image:type'), ['image/png']);
  assert.ok(metaTags(html, 'og:image:alt')[0].length > 20, 'og:image:alt describes the card');
  assert.ok(metaTags(html, 'twitter:image:alt')[0].length > 20, 'twitter:image:alt describes the card');
  const url = new URL(imageUrl);
  assert.equal(url.origin, 'https://aariv.xyz');
  assert.equal(url.pathname, '/capgate/docs/og-preview.png');
  assert.equal(html.match(/property="og:url"\s+content="([^"]+)"/)[1], 'https://aariv.xyz/capgate/');

  const file = path.join(root, 'docs', 'og-preview.png');
  assert.ok(statSync(file).size > 1000, 'committed preview image is present and not a stub');
  const png = readFileSync(file);
  assert.equal(png.subarray(0, 8).toString('hex'), '89504e470d0a1a0a');
  assert.equal(png.toString('ascii', 12, 16), 'IHDR');
  assert.equal(png.readUInt32BE(16), 1200);
  assert.equal(png.readUInt32BE(20), 630);
  assert.equal(png.toString('ascii', png.length - 8, png.length - 4), 'IEND');

  const generator = read('scripts/og-preview.mjs');
  assert.ok(generator.length > 5000, 'the render script that produces the PNG is committed with it');
  assert.equal([...generator].every((ch) => ch.charCodeAt(0) < 128), true, 'the render script is ASCII');
  assert.equal(generator.includes('innerHTML') || generator.includes('outerHTML') || generator.includes('insertAdjacentHTML'), false, 'the render script injects no markup');
});
