const fs=require('fs'),vm=require('vm');
const html=fs.readFileSync(__dirname+'/dashboard.html','utf8');
let source=html.split('<script>')[1].split('</script>')[0].replace('refresh();setInterval(refresh,15000);','');
class Element{constructor(tag){this.tagName=tag;this.children=[];this.dataset={};this.style={};this.attributes={};this.value='24';this._text=''}set textContent(v){this._text=String(v);this.children=[]}get textContent(){return this._text}append(...nodes){this.children.push(...nodes)}appendChild(n){this.children.push(n);return n}replaceChildren(...nodes){this._text='';this.children=[...nodes]}setAttribute(k,v){this.attributes[k]=v}}
const ids={};for(const m of html.matchAll(/id="([^"]+)"/g))ids[m[1]]=new Element('div');
const document={getElementById:id=>{if(!ids[id])throw Error('missing DOM '+id);return ids[id]},createElement:t=>new Element(t),createElementNS:(_,t)=>new Element(t),createTextNode:t=>{const n=new Element('#text');n.textContent=t;return n}};
const fixedNow=JSON.parse(fs.readFileSync(process.argv[2],'utf8'))[0].data.latest.ts*1000;class FixedDate extends Date{static now(){return fixedNow}}
const ctx={document,Date:FixedDate,Math,Number,Set,fetch:()=>{throw Error('unexpected network')},setInterval:()=>{}};vm.createContext(ctx);vm.runInContext(source,ctx);
const cases=JSON.parse(fs.readFileSync(process.argv[2],'utf8'));
for(const test of cases){ctx.render(test.data);if(!ids.serverstate.textContent.includes(test.expected))throw Error(`${test.name}: ${ids.serverstate.textContent}`);}
console.log(`${cases.length} dashboard renders passed (normal / persistent blocking / OOM / legacy / stale / partial telemetry)`);
