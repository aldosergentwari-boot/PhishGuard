(() => {
  const $ = id => document.getElementById(id);
  let token = "";
  let activeRequest = null;
  let preparedMailto = "";
  const esc = value => String(value ?? "").replace(/[&<>"']/g, ch => ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[ch]));
  const date = value => { if(!value)return "—"; const d=new Date(value); return Number.isNaN(d.getTime())?esc(value):d.toLocaleString(); };
  const money = (amount, currency) => {
    const value = Number(amount || 0);
    try { return new Intl.NumberFormat(undefined,{style:"currency",currency,maximumFractionDigits:2}).format(value); }
    catch (_) { return value.toFixed(2) + " " + currency; }
  };
  async function csrf(){
    const r=await fetch("/api/auth/csrf",{credentials:"same-origin",cache:"no-store"});
    const d=await r.json(); if(!r.ok||!d.csrf_token)throw new Error("Secure owner session unavailable.");
    token=d.csrf_token;
  }
  async function api(url,options={}){
    const headers={...(options.headers||{})};
    if(options.method&&options.method!=="GET"){if(!token)await csrf();headers["X-CSRF-Token"]=token;}
    const r=await fetch(url,{...options,headers,credentials:"same-origin",cache:"no-store"});
    const d=await r.json();
    if(r.status===401){location.assign("/admin/login");throw new Error("Owner session expired.");}
    if(!r.ok)throw new Error(d.error||"Request failed.");
    return d;
  }
  function draftFor(r){
    const title=r.plan_id==="pro"?"Pro":"Business";
    return {
      subject:"PhishGuard "+title+" subscription request #"+r.id+" — next steps",
      body:"Dear "+r.customer_name+",\n\nThank you for choosing PhishGuard and submitting your request for the "+title+" plan.\n\nWe have received your request and are reviewing the details. Your current plan will remain unchanged until payment has been independently verified and your subscription is approved.\n\nCountry: "+(r.country_name||"Not supplied")+"\nUSD base price: "+money(r.base_amount_usd,"USD")+"\nRequested amount: "+money(r.quoted_amount,r.currency_code||"USD")+"\nLocal equivalent: "+(Number(r.local_amount)>0?(Number(r.local_amount)>0?money(r.local_amount,r.local_currency||"USD"):"Unavailable"):"Unavailable")+"\nExchange rate: 1 USD = "+(Number(r.local_exchange_rate)>0?Number(r.local_exchange_rate).toLocaleString(undefined,{maximumFractionDigits:6}):"Unavailable")+" "+(r.local_currency||"USD")+"\nPreferred payment method: "+String(r.payment_method||"").replaceAll("_"," ")+"\n\nPlease reply to this email if you need clarification or would like us to confirm the payment instructions before proceeding.\n\nKind regards,\nPhishGuard Customer Support"
    };
  }
  function openComposer(r){
    activeRequest=r;
    preparedMailto="";
    const draft=draftFor(r);
    $("customerEmailRecipient").textContent=r.customer_name+" · "+r.customer_email+" · Request #"+r.id;
    $("customerEmailSubject").value=draft.subject;
    $("customerEmailBody").value=draft.body;
    $("customerEmailFeedback").textContent="This message will be emailed to the customer and saved in their in-app notifications.";
    $("openPreparedCustomerEmail").hidden=true;
    $("customerEmailModal").style.display="grid";
  }
  function closeComposer(){ $("customerEmailModal").style.display="none"; activeRequest=null; }
  async function load(){
    const body=$("subscriptionRequestsTable");
    if(!body)return;
    if(!body.querySelector("tr"))body.innerHTML='<tr><td colspan="8" class="empty">Loading requests…</td></tr>';
    try{
      const status=$("subscriptionRequestStatus")?.value ?? "pending";
      const query=new URLSearchParams({limit:"100",status});
      const d=await api("/api/admin/management/subscription-requests?"+query);
      $("subscriptionPendingCount").textContent=Number(d.pending_count||0).toLocaleString();
      const badge=$("subscriptionRequestBadge");
      if(badge){badge.textContent=String(d.pending_count||0);badge.hidden=!d.pending_count;}
      body.innerHTML=d.requests.length?d.requests.map(r=>{
        const actions=(r.status==="pending" ? '<button class="btn" data-request-instructions="'+r.id+'">Send payment instructions</button> ' : '')+
          '<button class="btn" data-request-contact="'+r.id+'">Reply by email</button> '+
          (r.status==="pending"
            ? '<button class="btn primary" data-request-approve="'+r.id+'">Approve & activate</button> <button class="btn" data-request-reject="'+r.id+'">Reject</button>'
            : '<span class="muted">Reviewed '+date(r.reviewed_at)+'</span>');
        return '<tr class="subscription-request-row"><td><div class="subreq-primary">#'+esc(r.id)+'</div><small class="subreq-muted">'+date(r.created_at)+'</small></td>'+
          '<td><div class="subreq-primary">'+esc(r.customer_name)+'</div><small>'+esc(r.customer_email)+'</small><small class="subreq-muted">Account #'+esc(r.user_id)+' · Current: '+esc(r.current_plan)+'</small></td>'+
          '<td><div class="subreq-plan"><strong>'+esc(r.plan_id.toUpperCase())+'</strong><span>'+money(r.base_amount_usd,"USD")+' USD / '+(r.plan_id==="pro"?"month":"7 months")+'</span></div><div class="subreq-detail"><span>Requested</span><strong>'+money(r.quoted_amount,r.currency_code||"USD")+'</strong></div><div class="subreq-detail"><span>Local equivalent</span><strong>'+(Number(r.local_amount)>0?money(r.local_amount,r.local_currency||"USD"):"Unavailable")+'</strong></div><small>'+esc(r.country_name||"—")+' · '+esc(r.currency_code||"USD")+'</small><small class="subreq-muted">1 USD = '+(Number(r.local_exchange_rate)>0?Number(r.local_exchange_rate).toLocaleString(undefined,{maximumFractionDigits:6}):"Unavailable")+' '+esc(r.local_currency||"USD")+'</small></td>'+
          '<td><span class="subreq-nowrap">'+esc(r.phone_number||"—")+'</span></td><td><span class="subreq-method">'+esc(r.payment_method.replaceAll("_"," "))+'</span></td>'+
          '<td class="subreq-message">'+esc(r.message||"—")+
          (r.payment_proof_reference?'<small><strong>Payment reference:</strong> '+esc(r.payment_proof_reference)+'</small><small>'+esc(r.payment_proof_note||"")+'</small><small>Submitted: '+date(r.proof_submitted_at)+'</small>':'<small>Payment proof: not submitted</small>')+
          '</td><td>'+esc(r.status)+'</td><td>'+actions+'</td></tr>';
      }).join(""):'<tr><td colspan="8" class="empty">No subscription requests in this status.</td></tr>';
      $("subscriptionRequestsFeedback").textContent="Showing "+d.requests.length+" of "+d.total+" requests.";
    }catch(error){
      body.innerHTML='<tr><td colspan="8" class="empty">'+esc(error.message)+'</td></tr>';
    }
  }
  window.loadSubscriptionRequests=load;

  let instructionRequest = null;
  function closeInstructions(){ $("paymentInstructionsModal").style.display="none"; instructionRequest=null; }
  function openInstructions(r){
    instructionRequest=r;
    const methods={mtn_momo:"MTN Mobile Money",airtel_money:"Airtel Money",bank_transfer:"Bank transfer",card:"Card payment",international:"International payment",other:"Other agreed method"};
    $("paymentInstructionsRecipient").textContent=r.customer_name+" · "+r.customer_email+" · Request #"+r.id+" · "+(methods[r.payment_method]||r.payment_method);
    $("paymentInstructionsText").value="";
    $("paymentInstructionsFeedback").textContent="Enter the exact payment destination and steps for the selected method. No payment gateway is used.";
    $("paymentInstructionsModal").style.display="grid";
  }
  $("closePaymentInstructions")?.addEventListener("click",closeInstructions);
  $("paymentInstructionsModal")?.addEventListener("click",e=>{if(e.target.id==="paymentInstructionsModal")closeInstructions();});
  $("paymentInstructionsForm")?.addEventListener("submit",async e=>{
    e.preventDefault();if(!instructionRequest)return;
    const button=$("sendPaymentInstructions"),feedback=$("paymentInstructionsFeedback");
    button.disabled=true;feedback.textContent="Sending payment instructions…";
    try{
      await api("/api/admin/management/subscription-requests/"+instructionRequest.id+"/instructions",{
        method:"POST",headers:{"Content-Type":"application/json"},
        body:JSON.stringify({instructions:$("paymentInstructionsText").value.trim()})
      });
      feedback.textContent="Payment instructions sent. The customer has received an in-app notification.";
      await load();
      window.setTimeout(closeInstructions,900);
    }catch(error){feedback.textContent=error.message;}
    finally{button.disabled=false;}
  });

  $("closeCustomerEmail")?.addEventListener("click",closeComposer);
  $("customerEmailModal")?.addEventListener("click",e=>{if(e.target.id==="customerEmailModal")closeComposer();});
  $("customerEmailForm")?.addEventListener("submit",async e=>{
    e.preventDefault();
    if(!activeRequest)return;
    const button=$("sendCustomerEmail");
    const feedback=$("customerEmailFeedback");
    button.disabled=true;
    $("openPreparedCustomerEmail").hidden=true;
    feedback.textContent="Sending and saving message…";
    try{
      const d=await api("/api/admin/management/subscription-requests/"+activeRequest.id+"/reply",{
        method:"POST",headers:{"Content-Type":"application/json"},
        body:JSON.stringify({subject:$("customerEmailSubject").value.trim(),message:$("customerEmailBody").value.trim()})
      });
      preparedMailto=d.mailto_url||"";
      feedback.textContent=d.message;
      if(!d.email_sent&&preparedMailto){
        const link=$("openPreparedCustomerEmail");
        link.href=preparedMailto;
        link.hidden=false;
        link.textContent="Open prepared email to send manually";
      }
    }catch(error){feedback.textContent=error.message;}
    finally{button.disabled=false;}
  });
  document.addEventListener("click",async event=>{
    const target=event.target;
    if(target.id==="subscriptionRequestsRefresh"||target.id==="subscriptionRequestFilter"){await load();return;}
    const instructions=target.closest("[data-request-instructions]");
    const contact=target.closest("[data-request-contact]");
    const approve=target.closest("[data-request-approve]");
    const reject=target.closest("[data-request-reject]");
    try{
      if(instructions){
        const all=await api("/api/admin/management/subscription-requests?status=&limit=100");
        const selected=all.requests.find(item=>Number(item.id)===Number(instructions.dataset.requestInstructions));
        if(selected)openInstructions(selected);
      }else if(contact){
        const id=Number(contact.dataset.requestContact);
        const row=await api("/api/admin/management/subscription-requests?status=&limit=100");
        const request=row.requests.find(item=>Number(item.id)===id);
        if(request)openComposer(request);
      }else if(approve){
        const allRequests=await api("/api/admin/management/subscription-requests?status=&limit=100");
        const selected=allRequests.requests.find(item=>Number(item.id)===Number(approve.dataset.requestApprove));
        if(!selected)throw new Error("Subscription request could not be loaded. Refresh and try again.");
        const reference=prompt("Enter the payment transaction reference or a clear record of the manual payment.");
        if(!reference||reference.trim().length<3)return;
        const suggestedAmount=Number(selected.quoted_amount||selected.base_amount_usd||0).toFixed(2);
        const amountText=prompt("Enter the actual amount received (numbers only):",suggestedAmount);
        if(!amountText||!Number.isFinite(Number(amountText))||Number(amountText)<=0)return;
        const suggestedCurrency=selected.currency_code||"USD";
        const currency=(prompt("Enter the 3-letter currency code (e.g. RWF or USD):",suggestedCurrency)||"").trim().toUpperCase();
        if(!/^[A-Z]{3}$/.test(currency))return;
        if(!confirm("Have you independently verified that "+amountText+" "+currency+" has arrived in your account? Only continue if the money is confirmed."))return;
        await api("/api/admin/management/subscription-requests/"+approve.dataset.requestApprove+"/approve",{
          method:"POST",headers:{"Content-Type":"application/json"},
          body:JSON.stringify({payment_confirmed:true,payment_reference:reference.trim(),payment_amount:Number(amountText),payment_currency:currency,admin_note:"Payment independently verified by owner."})
        });
        $("subscriptionRequestsFeedback").textContent="Payment confirmed, subscription activated and payment history updated.";
        await load();
      }else if(reject){
        const note=prompt("Reason for rejecting this subscription request (at least 3 characters):");
        if(!note||note.trim().length<3)return;
        await api("/api/admin/management/subscription-requests/"+reject.dataset.requestReject+"/reject",{
          method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({admin_note:note.trim()})
        });
        $("subscriptionRequestsFeedback").textContent="Request rejected and customer notified.";
        await load();
      }
    }catch(error){$("subscriptionRequestsFeedback").textContent=error.message;}
  });
  csrf().then(load).then(()=>window.setInterval(()=>{ if(document.visibilityState==="visible"&&!activeRequest) load(); },50000)).catch(error=>{if($("subscriptionRequestsFeedback"))$("subscriptionRequestsFeedback").textContent=error.message;});
})();