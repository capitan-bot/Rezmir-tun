/* Dynamic rendering smoke test, no browser or network. A real Chromium test is still required. */
const vm=require('vm'),fs=require('fs'),assert=require('assert'),path=require('path');
const els=new Map();
function make(){return {dataset:{},style:{},classList:{toggle(){},add(){}},querySelectorAll(){return []},addEventListener(){},innerHTML:'',textContent:'',hidden:false}}
const document={body:{appendChild(){}},createElement(){return {...make(),setAttribute(){},showModal(){this.open=true},close(){this.open=false},querySelector(){return {scrollTop:0}}}},getElementById(id){if(!els.has(id))els.set(id,make());return els.get(id)},querySelectorAll(){return []},addEventListener(){},documentElement:make()};
const context=vm.createContext({document,localStorage:{getItem(){return null},setItem(){}},window:{scrollTo(){}},console,setInterval(){},clearInterval(){},setTimeout(){},Date});
vm.runInContext(fs.readFileSync(path.join(__dirname,'../assets/panel/app.js'),'utf8'),context);
const result=vm.runInContext(`
opsData={schedule:'daily',retention:7,telegram_enabled:false,last_alert_ok:null,backups:[{name:'config-1234567890-1234567890abcdef.json',at:1234567890,bytes:1024}],history:[{at:1234567890,online:1,total:2,running:1,problems:1,entry_reporting:1,entry_rx_bps:80000,entry_tx_bps:40000,exit_reporting:0,exit_rx_bps:null,exit_tx_bps:null}]};
[settings(),monitorView()]
`,context);
assert(result[0].includes('telegram-form')&&result[0].includes('backup-settings-form')&&result[0].includes('ops-backup-restore'));
assert(result[1].includes('traffic-chart')&&result[1].includes('0.08 Mbps')&&result[1].includes('0.04 Mbps'));
const flow=vm.runInContext(`
data={nodes:[{id:'e',name:'respina',role:'entry',online:true,endpoint:{host:'192.0.2.1',base:30000}},{id:'x',name:'germany',role:'exit',online:true}],groups:[],revision:5};
rzFlow={kind:'create',step:0,g:{entry:'e',exit:'x',name:'demo',mode:'reverse',transport:'tcp',profile:'balanced',protocol:'both',ports:[]},revision:5};
const view=rzTransfer();
const parse=rzParse('۱۰.۲۳, 2523،443');
[view,parse,rzServerChoices('exit'),rzPayload(rzFlow)]
`,context);
assert(flow[0].includes('IP Spoof')&&flow[0].includes('data-value="tcp"')&&flow[0].includes('disabled aria-disabled="true"'));
assert.deepStrictEqual(Array.from(flow[1].ports),[1023,2523,443]);
assert(flow[2].includes('در سمت مقابل انتخاب شده')&&flow[3].expected_revision===5);
console.log('PASS grouped wizard transport visibility, disabled spoof, role selection, port parser, revision payload');
console.log('PASS dynamic settings / Telegram form / backup list / monitoring render with sample fixture (not visual browser test)');
