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
 if(t=='set'){loadSet();loadStats();timer=setInterval(loadStats,5000)}}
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
const row=r=>`<tr><td class="t">${fmtT(r.ts)}</td><td>${esc(r.host)}</td><td>${r.fac}</td><td><span class="sev s${r.severity}">${r.sev}</span></td><td>${esc(r.program)}</td><td class="msg">${esc(r.message)}</td></tr>`;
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
 b.insertAdjacentHTML('beforeend',d.rows.reverse().map(r=>`${fmtT(r.ts)} <b>${esc(r.host)}</b> [${r.sev}] ${esc(r.program)}: ${esc(r.message)}\n`).join(''));
 if(b.childNodes.length>2000)b.removeChild(b.firstChild);if(stick)b.scrollTop=b.scrollHeight}
$('#l_pause').onclick=e=>{paused=!paused;e.target.textContent=paused?'继续':'暂停'};
$('#l_clear').onclick=()=>$('#livebox').textContent='';
// settings
async function loadSet(){const s=await api('/api/settings');$('#s_days').value=s.retention_days;$('#s_rows').value=s.max_rows}
$('#saveSet').onclick=async()=>{await post('/api/settings',{retention_days:$('#s_days').value,max_rows:$('#s_rows').value});alert('已保存')};
$('#savePw').onclick=async()=>{const r=await post('/api/settings',{old_password:$('#p_old').value,new_password:$('#p_new').value});alert(r.error||'密码已修改');if(!r.error){$('#p_old').value=$('#p_new').value=''}};
$('#btnTest').onclick=async()=>{await post('/api/test',{});alert('已写入')};
show('dash');
