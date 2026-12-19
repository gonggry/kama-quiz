const fs=require('node:fs');
const records=fs.readdirSync('questions').filter(f=>/^part-/.test(f)).sort().flatMap(f=>JSON.parse(fs.readFileSync('questions/'+f,'utf8')));
fs.mkdirSync('exports',{recursive:true});
fs.writeFileSync('exports/bank.jsonl', records.map(r=>JSON.stringify(r)).join('\n')+'\n');
console.log(records.length,'questions');
