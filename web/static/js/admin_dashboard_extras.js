(()=>{const $=id=>document.getElementById(id),esc=v=>String(v??"").replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c])),dt=v=>{let d=new Date(v);return v&&!isNaN(d)?d.toLocaleString():esc(v||"—")};
async function get(u){let r=await fetch(u,{credentials:"same-origin",cache:"no-store"}),d=await r.json();if(r.status===401){location.assign("/admin/login");throw Error("Owner session expired");}if(!r.ok)throw Error(d.error||"Request failed");return d}
async function activity(){let el=$("recentActivity");if(!el)return;try{let d=await get("/api/admin/management/audit?limit=6");el.innerHTML=d.events.length?d.events.map(x=>'<tr><td>'+dt(x.created_at)+'</td><td>'+esc(x.actor_email)+'</td><td>'+esc(x.action)+'</td><td>'+esc(x.target_type)+' #'+esc(x.target_id)+'</td><td>'+esc(x.details||"—")+'</td></tr>').join(""):'<tr><td colspan="5" class="empty">No administrative activity yet.</td></tr>'}catch(e){el.innerHTML='<tr><td colspan="5" class="empty">'+esc(e.message)+'</td></tr>'}}
function bars(id,rows,total){let el=$(id);if(!el)return;if(!total){el.innerHTML='<div class="empty">No data available yet.</div>';return}el.innerHTML=rows.map(([n,v,k])=>'<div class="bar-row"><div class="bar-meta"><span>'+esc(n)+'</span><strong>'+v+' <small>('+((v/total)*100).toFixed(1)+'%)</small></strong></div><div class="bar-track"><span class="bar-fill '+k+'" style="width:'+Math.min(100,v/total*100)+'%"></span></div></div>').join("")}
async function charts(){try{let a=(await get("/api/admin/management/analytics")).analytics;bars("customerHealthChart",[["Active customers",a.active_users,"violet"],["Inactive customers",Math.max(0,a.total_users-a.active_users),"muted"]],a.total_users);let p=a.payment_counts||{},r=[["Successful",+(p.successful||0),"green"],["Pending",+(p.pending||0),"violet"],["Failed",+(p.failed||0),"red"],["Cancelled",+(p.cancelled||0),"muted"]];bars("paymentStatusChart",r.filter(x=>x[1]),r.reduce((s,x)=>s+x[1],0))}catch(e){["customerHealthChart","paymentStatusChart"].forEach(id=>{if($(id))$(id).innerHTML='<div class="empty">'+esc(e.message)+'</div>'})}}
async function serviceStatus(){const dot=$("adminServiceDot"),label=$("adminServiceText");const set=ok=>{if(dot)dot.classList.toggle("is-offline",!ok);if(label)label.textContent=ok?"SERVICE ONLINE":"SERVICE UNREACHABLE"};if(!navigator.onLine){set(false);return}try{const r=await fetch("/api/status",{credentials:"same-origin",cache:"no-store"});if(!r.ok)throw Error();const d=await r.json();set(d.success===true)}catch(_){set(false)}}
async function threatTrend(){const el=$("adminThreatTrend");if(!el)return;try{const d=(await get("/api/admin/management/analytics")).analytics;const rows=d.scan_activity_7d||[];const max=Math.max(1,...rows.map(x=>Number(x.count)||0));el.innerHTML=rows.map(x=>{const value=Number(x.count)||0;const day=new Date(x.day+"T00:00:00Z");return '<div class="cyber-trend-column"><div class="cyber-trend-value">'+value.toLocaleString()+'</div><div class="cyber-trend-track"><span style="height:'+Math.max(value?8:2,value/max*100)+'%"></span></div><small>'+day.toLocaleDateString(undefined,{weekday:"short",timeZone:"UTC"})+'</small></div>'}).join("")||'<div class="cyber-empty">No scan activity recorded in this period.</div>'}catch(e){el.innerHTML='<div class="cyber-empty">'+esc(e.message)+'</div>'}}

const titles={overview:"Website overview",users:"Customer accounts",payments:"Payments",credits:"Scan credit management","advanced-users":"Manage customers","advanced-payments":"Payment details",analytics:"Business analytics",subscriptions:"Subscriptions",monetization:"Ads & monetization",audit:"Security audit log",notifications:"Customer notifications"};
document.addEventListener("click",e=>{let n=e.target.closest(".nav[data-section]");if(n){let s=n.dataset.section;if($("pageTitle"))$("pageTitle").textContent=titles[s]||"Management";if(s==="analytics")charts();if(s==="overview")activity()}if(e.target.closest('[data-go="audit"]')&&$("pageTitle"))$("pageTitle").textContent=titles.audit});
activity();
charts();
threatTrend();
serviceStatus();
let liveRefreshBusy=false;
window.setInterval(async()=>{if(document.hidden||liveRefreshBusy)return;liveRefreshBusy=true;try{await serviceStatus();if(document.querySelector("#section-overview.active")){await Promise.allSettled([activity(),threatTrend()]);document.getElementById("refresh")?.click()}if(document.querySelector("#section-analytics.active"))await charts()}finally{liveRefreshBusy=false}},60000);
window.addEventListener("online",serviceStatus);
window.addEventListener("offline",serviceStatus);
/* Add accessible labels before responsive table rows become compact cards. */
function labelAdminTables(){
 document.querySelectorAll(".table-wrap table").forEach(table=>{
  const labels=Array.from(table.querySelectorAll("thead th")).map(th=>th.textContent.trim());
  table.querySelectorAll("tbody tr").forEach(row=>{
   Array.from(row.cells).forEach((cell,index)=>{
    if(cell.hasAttribute("colspan"))return;
    if(!cell.dataset.label)cell.dataset.label=labels[index]||"DETAIL";
   });
  });
 });
}
labelAdminTables();
const adminTableObserver=new MutationObserver(labelAdminTables);
document.querySelectorAll(".table-wrap").forEach(wrap=>adminTableObserver.observe(wrap,{childList:true,subtree:true}));
})();