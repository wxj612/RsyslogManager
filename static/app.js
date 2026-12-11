const $=s=>document.querySelector(s), esc=s=>String(s??'').replace(/[&<>"]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]));
const fmtT=t=>{const d=new Date(t*1000),p=n=>String(n).padStart(2,'0');return `${d.getFullYear()}-${p(d.getMonth()+1)}-${p(d.getDate())} ${p(d.getHours())}:${p(d.getMinutes())}:${p(d.getSeconds())}`};
async function api(u,o){const r=await fetch(u,o);if(r.status==401){location='/login';return}return r.json()}
const post=(u,b)=>api(u,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(b)});
let meta, tab='dash', timer;
document.querySelectorAll('nav a').forEach(a=>a.onclick=()=>show(a.dataset.tab));
function show(t){tab=t;document.querySelectorAll('nav a').forEach(a=>a.classList.toggle('active',a.dataset.tab==t));
 document.querySelectorAll('main>section').forEach(s=>s.hidden=s.id!=t);clearInterval(timer);
 if(t=='dash'){loadStats();timer=setInterval(loadStats,5000)}
 if(t=='logs'){loadMeta().then(()=>search(0))}
 if(t=='live'){liveInit();timer=setInterval(livePoll,2000)}
 if(t=='set'){loadSet();loadStats();timer=setInterval(loadStats,5000)}
 if(t=='alert'){loadAlert();timer=setInterval(loadAlert,10000)}
 if(t=='ai'){loadAI();timer=setInterval(loadAIReports,5000)}}
const sz=b=>b>1<<30?(b/(1<<30)).toFixed(2)+' GB':b>1<<20?(b/(1<<20)).toFixed(1)+' MB':(b/1024).toFixed(0)+' KB';
function bars(el,a,max){const m=Math.max(1,...a.map(x=>x.c));el.innerHTML=a.map(x=>`<div class="bar"><span class="n" title="${esc(x.name)}">${esc(x.name)}</span><i style="width:${x.c/m*55}%"></i><em>${x.c}</em></div>`).join('')||'<span class="muted">暂无数据</span>'}
async function loadStats(){const s=await api('/api/stats');if(!s)return;
 if(tab=='dash'){
 $('#cards').innerHTML=[['日志总数',s.total],['最近1分钟',s.last_min],['数据库大小',sz(s.db_size)],['已接收(本次运行)',s.receiver.received]].map(([l,n])=>`<div class="card"><div class="n">${n}</div><div class="l">${l}</div></div>`).join('');
 chart(s.series);bars($('#sevbars'),s.severity);bars($('#hostbars'),s.top_hosts)}
 $('#recvinfo').innerHTML=`UDP 端口: <b>${s.receiver.udp_port??'未启动'}</b> &nbsp; TCP 端口: <b>${s.receiver.tcp_port??'未启动'}</b> &nbsp; 已接收: ${s.receiver.received} &nbsp; 丢弃: ${s.receiver.dropped} &nbsp; 队列: ${s.queue}`+(s.receiver.errors.length?`<div class="err">${s.receiver.errors.map(esc).join('<br>')}</div>`:'')}
function chart(d){const c=$('#c1'),w=c.width=c.clientWidth*2,h=c.height=400,x=c.getContext('2d');x.clearRect(0,0,w,h);
 const m=Math.max(1,...d.map(a=>a.c)),bw=(w-60)/d.length;x.font='20px sans-serif';x.fillStyle='#888';x.fillText(m,0,20);
 d.forEach((a,i)=>{const bh=(h-50)*a.c/m;x.fillStyle='#2d5bd9';x.fillRect(50+i*bw+3,h-30-bh,bw-6,bh);
  if(i%3==0){x.fillStyle='#888';x.fillText(new Date(a.t*1000).getHours()+'h',50+i*bw,h-6)}})}
// logs
async function loadMeta(){if(meta)return;meta=await api('/api/meta');
 const fill=(id,a,off)=>{$(id).innerHTML=$(id).options[0].outerHTML+a.map((v,i)=>`<option value="${off?i:esc(v)}">${esc(v)}</option>`).join('')};
 fill('#f_host',meta.hosts);fill('#f_program',meta.programs);fill('#f_sev',meta.severities,1);fill('#f_fac',meta.facilities,1);fill('#l_sev',meta.severities,1)}
const PS=100;let off=0,total=0;
function qs(){const p=new URLSearchParams(),v=(k,id)=>{if($(id).value)p.set(k,$(id).value)};
 v('q','#f_q');v('host','#f_host');v('program','#f_program');v('severity','#f_sev');v('facility','#f_fac');
 if($('#f_from').value)p.set('from',Math.floor(new Date($('#f_from').value)/1000));if($('#f_to').value)p.set('to',Math.floor(new Date($('#f_to').value)/1000));return p}
const row=r=>`<tr><td class="t">${fmtT(r.ts)}</td><td>${esc(r.host)}</td><td>${r.fac}</td><td><span class="sev s${r.severity}">${r.sev}</span></td><td>${esc(r.program)}</td><td>${r.repeat_count>1?'×'+r.repeat_count:''}</td><td class="msg">${esc(r.message)}</td></tr>`;
async function search(o){off=Math.max(0,o);const p=qs();p.set('limit',PS);p.set('offset',off);const d=await api('/api/logs?'+p);total=d.total;
 $('#tbl tbody').innerHTML=d.rows.map(row).join('');$('#pginfo').textContent=`共 ${total} 条, 第 ${total?off+1:0}-${Math.min(off+PS,total)} 条`}
$('#btnSearch').onclick=()=>search(0);$('#prev').onclick=()=>search(off-PS);$('#next').onclick=()=>off+PS<total&&search(off+PS);
$('#f_q').onkeydown=e=>e.key=='Enter'&&search(0);
$('#btnExport').onclick=()=>location='/api/export?'+qs();
$('#btnPurge').onclick=async()=>{const p=qs();if(!confirm(`将删除当前筛选条件匹配的 ${total} 条日志(未设条件则删除全部),确定?`))return;
 const o={};p.forEach((v,k)=>o[k]=v);const r=await post('/api/purge',o);alert('已删除 '+r.deleted+' 条');search(0)};
// live
let lastId=0,paused=false;
function liveInit(){loadMeta();livePoll()}
async function livePoll(){if(paused)return;const p=new URLSearchParams({after_id:lastId,limit:200});
 if($('#l_q').value)p.set('q',$('#l_q').value);if($('#l_sev').value)p.set('severity',$('#l_sev').value);
 if(!lastId){const d=await api('/api/stats');}
 const d=await api('/api/logs?'+p);if(!d||!d.rows.length)return;lastId=Math.max(lastId,d.rows[0].id);const b=$('#livebox');
 const stick=b.scrollTop+b.clientHeight>=b.scrollHeight-30;
 b.insertAdjacentHTML('beforeend',d.rows.reverse().map(r=>`${fmtT(r.ts)} <b>${esc(r.host)}</b> [${r.sev}] ${esc(r.program)}${r.repeat_count>1?' ×'+r.repeat_count:''}: ${esc(r.message)}\n`).join(''));
 if(b.childNodes.length>2000)b.removeChild(b.firstChild);if(stick)b.scrollTop=b.scrollHeight}
$('#l_pause').onclick=e=>{paused=!paused;e.target.textContent=paused?'继续':'暂停'};
$('#l_clear').onclick=()=>$('#livebox').textContent='';
// settings
async function loadSet(){const s=await api('/api/settings');$('#s_days').value=s.retention_days;$('#s_rows').value=s.max_rows;$('#s_repeat').value=s.repeat_window_seconds}
$('#saveSet').onclick=async()=>{await post('/api/settings',{retention_days:$('#s_days').value,max_rows:$('#s_rows').value,repeat_window_seconds:$('#s_repeat').value});alert('已保存')};
$('#savePw').onclick=async()=>{const r=await post('/api/settings',{old_password:$('#p_old').value,new_password:$('#p_new').value});alert(r.error||'密码已修改');if(!r.error){$('#p_old').value=$('#p_new').value=''}};
$('#btnTest').onclick=async()=>{await post('/api/test',{});alert('已写入')};
// alerts
const SEVN=['emerg','alert','crit','err','warning','notice','info','debug'];
let editingRule=null, alertRules=[];
$('#r_severity').innerHTML=SEVN.map((n,i)=>`<option value="${i}"${i==7?' selected':''}>${n} 及以上</option>`).join('');
async function loadAlert(){
 const c=await api('/api/alerts/config');if(!c)return;
 $('#a_webhook').value=c.feishu_webhook||'';
 $('#a_secret_state').textContent=c.feishu_secret_set?'签名密钥已设置（不回显，留空保存不会清除）':'未设置签名密钥';
 const d=await api('/api/alerts/rules');alertRules=d.rules||[];
 $('#rules_tbl tbody').innerHTML=alertRules.map(r=>{
  const cond=[r.keywords&&('关键字:'+r.keywords),r.regex&&('正则:'+r.regex),
   '级别≤'+SEVN[r.severity],r.host&&('主机:'+r.host),r.program&&('程序:'+r.program)]
   .filter(Boolean).join(' / ');
  return `<tr><td>${esc(r.name)}</td><td>${r.enabled?'启用':'停用'}</td><td class="msg">${esc(cond)}</td>`+
   `<td>${r.window_seconds}秒/${r.threshold}次</td><td>${r.silence_seconds}秒</td>`+
   `<td><button onclick="editRule(${r.id})">编辑</button> <button onclick="toggleRule(${r.id},${r.enabled?0:1})">${r.enabled?'停用':'启用'}</button> `+
   `<button class="danger" onclick="delRule(${r.id})">删除</button></td></tr>`}).join('')
  ||'<tr><td colspan="6" class="muted">暂无规则</td></tr>';
 const e=await api('/api/alerts/events?limit=50');
 const st={sent:'已发送',failed:'发送失败',skipped:'未配置Webhook'};
 $('#events_tbl tbody').innerHTML=(e.events||[]).map(ev=>
  `<tr><td class="t">${fmtT(ev.ts)}</td><td>${esc(ev.rule_name)}</td><td>${esc(ev.host)}</td>`+
  `<td>${ev.window_seconds}秒/${ev.hit_count}次</td>`+
  `<td>${st[ev.send_status]||esc(ev.send_status)}${ev.send_error?'<div class="err">'+esc(ev.send_error)+'</div>':''}</td>`+
  `<td class="msg">${esc(ev.sample_message)}</td></tr>`).join('')
  ||'<tr><td colspan="6" class="muted">暂无告警事件</td></tr>';
}
function resetRuleForm(){editingRule=null;$('#a_rule_title').textContent='新建告警规则';$('#r_cancel').hidden=true;
 ['r_name','r_keywords','r_regex','r_host','r_program'].forEach(id=>$('#'+id).value='');
 $('#r_severity').value=7;$('#r_threshold').value=1;$('#r_window').value=300;$('#r_silence').value=1800;$('#r_enabled').checked=true}
window.editRule=id=>{const r=alertRules.find(x=>x.id==id);if(!r)return;editingRule=id;
 $('#a_rule_title').textContent='编辑规则: '+r.name;$('#r_cancel').hidden=false;
 $('#r_name').value=r.name;$('#r_keywords').value=r.keywords;$('#r_regex').value=r.regex;
 $('#r_severity').value=r.severity;$('#r_host').value=r.host;$('#r_program').value=r.program;
 $('#r_threshold').value=r.threshold;$('#r_window').value=r.window_seconds;
 $('#r_silence').value=r.silence_seconds;$('#r_enabled').checked=!!r.enabled;
 $('#r_name').scrollIntoView({behavior:'smooth'})};
window.toggleRule=async(id,on)=>{await post(`/api/alerts/rules/${id}/toggle`,{enabled:!!on});loadAlert()};
window.delRule=async id=>{if(!confirm('确定删除这条告警规则？'))return;
 await api(`/api/alerts/rules/${id}`,{method:'DELETE'});if(editingRule==id)resetRuleForm();loadAlert()};
$('#r_cancel').onclick=resetRuleForm;
$('#r_save').onclick=async()=>{
 const body={name:$('#r_name').value,keywords:$('#r_keywords').value,regex:$('#r_regex').value,
  severity:+$('#r_severity').value,host:$('#r_host').value,program:$('#r_program').value,
  threshold:+$('#r_threshold').value,window_seconds:+$('#r_window').value,
  silence_seconds:+$('#r_silence').value,enabled:$('#r_enabled').checked};
 const r=editingRule?await api(`/api/alerts/rules/${editingRule}`,
   {method:'PUT',headers:{'Content-Type':'application/json'},body:JSON.stringify(body)})
  :await post('/api/alerts/rules',body);
 if(r&&r.error){alert(r.error);return}
 resetRuleForm();loadAlert()};
$('#a_save_cfg').onclick=async()=>{
 const r=await post('/api/alerts/config',{feishu_webhook:$('#a_webhook').value,feishu_secret:$('#a_secret').value});
 if(r&&r.error){alert(r.error);return}
 $('#a_secret').value='';alert('已保存');loadAlert()};
$('#a_clear_secret').onclick=async()=>{await post('/api/alerts/config',{clear_secret:true});loadAlert()};
$('#a_test').onclick=async()=>{
 const r=await post('/api/alerts/test',{feishu_webhook:$('#a_webhook').value,feishu_secret:$('#a_secret').value});
 alert(r&&r.error?('发送失败: '+r.error):'测试消息已发送，请查看飞书群')};


// AI analysis
async function loadAI(){
 const d=await api('/api/ai/config');if(!d||!d.config)return;const c=d.config;
 $('#ai_url').value=c.base_url||'';$('#ai_model').value=c.model||'';
 $('#ai_timeout').value=c.timeout||120;
 $('#ai_key_state').textContent=c.api_key_set?'API Key 已设置（加密保存，不回显，留空保存不会清除）':'未设置 API Key';
 $('#ai_sched').checked=!!c.schedule_enabled;
 $('#ai_sched_interval').value=c.schedule_interval_hours||24;
 $('#ai_sched_range').value=c.schedule_range_hours||24;
 $('#ai_sched_push').checked=!!c.schedule_push_feishu;
 loadAIReports();
}
async function loadAIReports(){
 const d=await api('/api/ai/reports?limit=20');if(!d)return;
 const st={running:'分析中…',done:'完成',failed:'失败'};
 $('#ai_reports').innerHTML=(d.reports||[]).map(r=>
  `<div class="report"><b>#${r.id}</b> ${fmtT(r.created_at)} · ${r.trigger=='schedule'?'定时':'手动'} · `+
  `${fmtT(r.start_ts)} 至 ${fmtT(r.end_ts)} · 模型 ${esc(r.model||'')} · <b>${st[r.status]||esc(r.status)}</b>`+
  (r.error?`<div class="err">${esc(r.error)}</div>`:'')+
  (r.result?`<pre>${esc(r.result)}</pre>`:'')+'</div>').join('')
  ||'<span class="muted">暂无报告</span>';
 const running=(d.reports||[]).some(r=>r.status=='running');
 $('#ai_state').textContent=running?'分析进行中，报告会自动刷新…':'';
 $('#ai_run').disabled=running;
}
$('#ai_range').onchange=e=>{$('#ai_custom').hidden=e.target.value!='custom'};
$('#ai_save_cfg').onclick=async()=>{
 const r=await post('/api/ai/config',{base_url:$('#ai_url').value,model:$('#ai_model').value,
  api_key:$('#ai_key').value,timeout:+$('#ai_timeout').value,
  schedule_enabled:$('#ai_sched').checked,schedule_push_feishu:$('#ai_sched_push').checked,
  schedule_interval_hours:+$('#ai_sched_interval').value,
  schedule_range_hours:+$('#ai_sched_range').value});
 if(r&&r.error){alert(r.error);return}
 $('#ai_key').value='';alert('AI 配置已保存');loadAI()};
$('#ai_clear_key').onclick=async()=>{await post('/api/ai/config',{clear_key:true});alert('已清除 API Key');loadAI()};
$('#ai_run').onclick=async()=>{
 const body={range:$('#ai_range').value,push_feishu:$('#ai_push').checked};
 if(body.range=='custom'){
  if(!$('#ai_from').value||!$('#ai_to').value){alert('请选择自定义起止时间');return}
  body.from=Math.floor(new Date($('#ai_from').value)/1000);
  body.to=Math.floor(new Date($('#ai_to').value)/1000);
 }
 $('#ai_run').disabled=true;$('#ai_state').textContent='已提交，分析进行中…';
 const r=await post('/api/ai/analyze',body);
 if(r&&r.error){alert('分析未启动: '+r.error);$('#ai_run').disabled=false;$('#ai_state').textContent='';return}
 loadAIReports();
};

show('dash');
