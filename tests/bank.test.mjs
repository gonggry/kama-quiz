import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
test('Question shards preserve their order and answer variants',()=>{
 const rows=fs.readdirSync('questions').filter(f=>/^part-/.test(f)).sort().flatMap(f=>JSON.parse(fs.readFileSync('questions/'+f,'utf8')));
 assert.equal(rows.length,10375);
 assert.equal(rows.filter(q=>q.type==='多选').length,3605);
 assert.equal(rows.filter(q=>q.alts?.length).length,64);
 assert.equal(rows.filter(q=>q.doubt).length,16);
 rows.forEach((q,i)=>{assert.ok(q.stem&&q.sub&&q.opts.length>0);assert.equal(q.number,i+1)});
});
