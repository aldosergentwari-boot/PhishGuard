(()=>{const $=id=>document.getElementById(id),esc=v=>String(v??"").replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c])),dt=v=>{let d=new Date(v);return v&&!isNaN(d)?d.toLocaleString():esc(v||"—")};
async function get(u){let r=await fetch(u,{credentials:"same-origin",cache:"no-store"}),d=await r.json();if(r.status===401){location.assign("/admin/login");throw Error("Owner session expired");}if(!r.ok)throw Error(d.error||"Request failed");return d}
async function activity(){let el=$("recentActivity");if(!el)return;try{let d=await get("/api/admin/management/audit?limit=6");el.innerHTML=d.events.length?d.events.map(x=>'<tr><td>'+dt(x.created_at)+'</td><td>'+esc(x.actor_email)+'</td><td>'+esc(x.action)+'</td><td>'+esc(x.target_type)+' #'+esc(x.target_id)+'</td><td>'+esc(x.details||"—")+'</td></tr>').join(""):'<tr><td colspan="5" class="empty">No administrative activity yet.</td></tr>'}catch(e){el.innerHTML='<tr><td colspan="5" class="empty">'+esc(e.message)+'</td></tr>'}}
function bars(id,rows,total){let el=$(id);if(!el)return;if(!total){el.innerHTML='<div class="empty">No data available yet.</div>';return}el.innerHTML=rows.map(([n,v,k])=>'<div class="bar-row"><div class="bar-meta"><span>'+esc(n)+'</span><strong>'+v+' <small>('+((v/total)*100).toFixed(1)+'%)</small></strong></div><div class="bar-track"><span class="bar-fill '+k+'" style="width:'+Math.min(100,v/total*100)+'%"></span></div></div>').join("")}
async function charts(){try{let a=(await get("/api/admin/management/analytics")).analytics;bars("customerHealthChart",[["Active customers",a.active_users,"violet"],["Inactive customers",Math.max(0,a.total_users-a.active_users),"muted"]],a.total_users);let p=a.payment_counts||{},r=[["Successful",+(p.successful||0),"green"],["Pending",+(p.pending||0),"violet"],["Failed",+(p.failed||0),"red"],["Cancelled",+(p.cancelled||0),"muted"]];bars("paymentStatusChart",r.filter(x=>x[1]),r.reduce((s,x)=>s+x[1],0))}catch(e){["customerHealthChart","paymentStatusChart"].forEach(id=>{if($(id))$(id).innerHTML='<div class="empty">'+esc(e.message)+'</div>'})}}
async function threatTrend(){
 const el=$("adminThreatTrend");if(!el)return;
 try{
  const d=(await get("/api/admin/management/analytics")).analytics;
  const rows=Array.isArray(d.scan_activity_7d)?d.scan_activity_7d:[];
  const values=rows.map(x=>Number(x.total_scans)||0);
  const weekTotal=$("adminWeekTotal");
  if(weekTotal)weekTotal.textContent=values.reduce((sum,value)=>sum+value,0).toLocaleString();
  if(!rows.length){el.innerHTML='<div class="cyber-empty">No scan history is available for this period.</div>';return}
  const busiestDay=Math.max(1,...values),count=rows.length,left=70,step=count===7?93:558/Math.max(1,count-1),baseline=150;
  const points=rows.map((x,index)=>({x:left+index*step,y:baseline-(values[index]/busiestDay*90),value:values[index],day:new Date(x.day+"T00:00:00Z").toLocaleDateString(undefined,{weekday:"short",timeZone:"UTC"})}));
  const wave=points.reduce((path,point,index)=>{
   if(index===0)return "M "+point.x+" "+point.y;
   const previous=points[index-1],middle=(previous.x+point.x)/2;
   return path+" C "+middle+" "+previous.y+", "+middle+" "+point.y+", "+point.x+" "+point.y;
  },"");
  const area=wave+" L "+points[points.length-1].x+" "+baseline+" L "+points[0].x+" "+baseline+" Z";
  const bars=points.map(point=>'<g><title>'+point.value.toLocaleString()+' scans · '+esc(point.day)+' · Phishing, Suspicious and Legitimate</title>'+
   '<rect x="'+(point.x-14)+'" y="60" width="28" height="90" rx="4" class="cyber-wave-track"/>'+
   '<text x="'+point.x+'" y="49" class="cyber-wave-value">'+point.value.toLocaleString()+'</text>'+
   '<text x="'+point.x+'" y="168" class="cyber-wave-day">'+esc(point.day)+'</text></g>').join("");
  const clips=points.map(point=>'<rect x="'+(point.x-14)+'" y="60" width="28" height="90" rx="4"/>').join("");
  el.innerHTML='<svg class="cyber-wave-svg" viewBox="0 0 700 188" role="img" aria-label="Seven day admin scan analysis with a continuous wave-shaped fill">'+
   '<defs><linearGradient id="adminScanWaveFill" x1="0" y1="0" x2="0" y2="1"><stop offset="0%" stop-color="#24c9f4" stop-opacity=".92"/><stop offset="48%" stop-color="#278fe9" stop-opacity=".72"/><stop offset="100%" stop-color="#514bd8" stop-opacity=".42"/></linearGradient><linearGradient id="adminScanWaveLine" x1="0" y1="0" x2="1" y2="0"><stop offset="0%" stop-color="#35d8ed"/><stop offset="55%" stop-color="#259df0"/><stop offset="100%" stop-color="#655cf0"/></linearGradient><clipPath id="adminScanWaveBars">'+clips+'</clipPath></defs>'+
   bars+'<path d="'+area+'" class="cyber-admin-wave-fill" clip-path="url(#adminScanWaveBars)"/>'+
   '<path d="'+wave+'" class="cyber-admin-wave-line"/></svg>';
 }catch(e){el.innerHTML='<div class="cyber-empty">'+esc(e.message)+'</div>'}
}

const titles={overview:"Website overview",users:"Customer accounts",payments:"Payments",credits:"Scan credit management","advanced-users":"Manage customers","advanced-payments":"Payment details",analytics:"Business analytics",subscriptions:"Subscriptions",monetization:"Ads & monetization",audit:"Security audit log",notifications:"Customer notifications"};
document.addEventListener("click",e=>{let n=e.target.closest(".nav[data-section]");if(n){let s=n.dataset.section;if($("pageTitle"))$("pageTitle").textContent=titles[s]||"Management";if(s==="analytics")charts();if(s==="overview")activity()}if(e.target.closest('[data-go="audit"]')&&$("pageTitle"))$("pageTitle").textContent=titles.audit});
activity();
charts();
threatTrend();
let liveRefreshBusy=false;
window.setInterval(async()=>{if(document.hidden||liveRefreshBusy)return;liveRefreshBusy=true;try{await Promise.allSettled([activity(),threatTrend()]);if(document.querySelector("#section-overview.active")&&typeof window.loadOverview==="function")await window.loadOverview(true)}finally{liveRefreshBusy=false}},20000);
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

function startAdminMonthEndCountdown(elementId) {
    const element = document.getElementById(elementId);
    if (!element) return;
    const update = () => {
        const now = new Date();
        const nextMonth = new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth() + 1, 1));
        const todayUtc = Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate());
        const nextMonthUtc = Date.UTC(now.getUTCFullYear(), now.getUTCMonth() + 1, 1);
        // Exclude the current day; count only full calendar days after today.
        const days = Math.max(0, Math.round((nextMonthUtc - todayUtc) / 86400000) - 1);
        const value = element.querySelector("strong");
        const detail = element.querySelector("small");
        if (value) value.textContent = String(days);
        if (detail) detail.textContent = days === 1 ? "DAY AFTER TODAY" : "DAYS AFTER TODAY";
        element.setAttribute("aria-label", days + " full days remain after today in the UTC month");
    };
    update();
    window.setInterval(update, 60000);
}

document.addEventListener('DOMContentLoaded',()=>startAdminMonthEndCountdown('adminMonthCountdown'));
