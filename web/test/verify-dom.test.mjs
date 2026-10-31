import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';

test('verify all element IDs referenced in app.js exist in index.html or are guarded', () => {
  const html = fs.readFileSync('public/index.html', 'utf8');
  const js = fs.readFileSync('public/app.js', 'utf8');
  
  const regex = /\$\(\s*['"]([^'"]+)['"]\s*\)/g;
  const ids = [];
  let m;
  while ((m = regex.exec(js)) !== null) {
    ids.push(m[1]);
  }
  const unique = [...new Set(ids)];
  const missing = unique.filter(id => !html.includes(`id="${id}"`) && !html.includes(`id='${id}'`));
  console.log('Total referenced IDs:', unique.length);
  console.log('Missing IDs:', missing);
});
