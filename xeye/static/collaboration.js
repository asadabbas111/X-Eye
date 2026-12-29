"use strict";
(function () {
  const root = document.getElementById("case-manager");
  const dashboard = document.getElementById("case-dashboard");
  let active = "";
  const el = (tag, text) => textElement(tag, text);
  const json = (body) => ({method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify(body)});
  function form(title, fields, action, label="Save") {
    const box=document.createElement("form");
    box.className="inline";
    const heading=el("h3",title); heading.style.width="100%"; box.append(heading);
    for (const field of fields) {
      const holder=el("label",field.label || field.name);
      const input=document.createElement(field.options?"select":"input");
      input.name=field.name;
      if(field.options) field.options.forEach(value=>{const option=el("option",value);option.value=value;input.append(option);});
      else input.type=field.type || "text";
      input.value=field.value ?? (field.options ? field.options[0] : "");
      input.required=field.required !== false;
      holder.append(input);box.append(holder);
    }
    const button=el("button",label);box.append(button);
    box.addEventListener("submit",async event=>{
      event.preventDefault();button.disabled=true;
      try {await action(Object.fromEntries(new FormData(box)));status("Saved.");}
      catch(error){status(error.message);}
      finally{button.disabled=false;}
    });
    return box;
  }
  async function download(path, name) {
    const response=await fetch(path,{headers:{Authorization:"Bearer "+state.token}});
    if(!response.ok)throw new Error((await response.json()).detail || "Export failed.");
    const url=URL.createObjectURL(await response.blob());
    const anchor=el("a",name);anchor.href=url;anchor.download=name;anchor.click();
    setTimeout(()=>URL.revokeObjectURL(url),1000);
  }
  async function refresh() {
    if(!state.token)return;
    const data=await api("/api/workspace/dashboard");
    dashboard.replaceChildren(el("p",data.cases.length+" active cases shown. "+data.queue.length+" queued, running or failed jobs."));
    const groups=[
      ["Active cases",data.cases.map(row=>({text:row.title+" — "+row.status+", "+row.priority,caseId:row.id}))],
      ["Processing queue",data.queue.map(row=>({text:row.status+" — "+row.progress+"%"+(row.error_code?" — "+row.error_code:"")}))],
      ["Recent alerts",data.alerts.map(row=>({text:row.message+" — "+row.created_at,alert:row.seen?null:row.id}))],
      ["Top indicators",data.top_indicators.map(row=>({text:row.type+" — "+row.normalized_value+" ("+row.frequency+")"}))],
      ["Model status",Object.entries(data.models).map(([name,row])=>({text:name+" — "+row.version}))],
      ["Source health",data.source_health.sources.map(row=>({text:row.source+" — "+row.state}))]
    ];
    for(const [name,items] of groups) {
      const details=document.createElement("details");details.append(el("summary",name));
      const list=document.createElement("ul");
      for(const row of items) {
        const item=el("li",row.text);
        if(row.caseId){const button=el("button","Open case");button.addEventListener("click",()=>openCase(row.caseId).catch(error=>status(error.message)));item.append(button);}
        if(row.alert){const button=el("button","Mark read");button.addEventListener("click",()=>api("/api/workspace/alerts/"+row.alert+"/read",json({})).then(refresh).catch(error=>status(error.message)));item.append(button);}
        list.append(item);
      }
      if(!items.length)list.append(el("li","No records."));
      details.append(list);dashboard.append(details);
    }
    const me=await api("/api/workspace/me");
    if(me.role==="Admin")dashboard.append(form("Create local account",[{name:"username"},{name:"password",type:"password"},{name:"role",options:["Analyst","Viewer","Lead Investigator","Admin"]}],async data=>api("/api/workspace/accounts",json(data))));
    dashboard.append(form("Enable authenticator 2FA",[{name:"password",type:"password"}],async data=>{
      const setup=await api("/api/workspace/totp/enroll",json(data));
      const output=el("p","Enter this setup key in your authenticator: "+setup.secret);
      dashboard.append(output);
      dashboard.append(form("Confirm authenticator",[{name:"password",type:"password"},{name:"code"}],async confirmation=>{
        await api("/api/workspace/totp/confirm",json(confirmation));
        output.remove();status("2FA enabled. Sign in again with a fresh code.");
      },"Confirm"));
    },"Enroll"));
    dashboard.append((()=>{
      const box=document.createElement("form");const label=el("label","Import case package");
      const input=document.createElement("input");input.type="file";input.accept=".zip";label.append(input);
      const button=el("button","Import");box.append(label,button);
      box.addEventListener("submit",async event=>{
        event.preventDefault();
        try {
          if(!input.files[0])return;
          const result=await api("/api/workspace/import",{method:"POST",body:input.files[0]});
          await loadCases();await openCase(result.case_id);
        }catch(error){status(error.message);}
      });return box;
    })());
  }
  async function detail(id) {
    active=id;
    const data=await api("/api/workspace/cases/"+id);
    root.replaceChildren(el("h2","Manage selected case"));
    const meta=data.details;
    root.append(form("Status and assignment",[
      {name:"status",options:["open","in_progress","review","closed"],value:meta.status},
      {name:"priority",options:["low","normal","high","critical"],value:meta.priority},
      {name:"assignee",options:["",...data.members.map(row=>row.user_id)],value:meta.assignee,required:false},
      {name:"tags",value:JSON.parse(meta.tags).join(", "),required:false}
    ],async input=>{
      await api("/api/workspace/cases/"+id,{...json({...input,assignee:input.assignee||null,tags:input.tags.split(",").map(v=>v.trim()).filter(Boolean),version:meta.version}),method:"PATCH"});
      await detail(id);
    }));
    root.append(form("Case access",[{name:"username"},{name:"role",options:["Lead Investigator","Analyst","Viewer"]}],async input=>{
      await api("/api/workspace/cases/"+id+"/members",{...json(input),method:"PUT"});await detail(id);
    }));
    root.append(form("Add investigator note",[{name:"body",label:"Note"}],async input=>{
      await api("/api/workspace/cases/"+id+"/notes",json(input));await detail(id);
    }));
    for(const note of data.notes)root.append(el("p",note.created_at+" — "+note.body));
    root.append(form("Merge selected receipts into another case",[{name:"target",label:"Target case ID"},{name:"evidence",label:"Evidence IDs separated by commas"}],async input=>{
      await api("/api/workspace/cases/"+id+"/merge",json({...input,evidence:input.evidence.split(",").map(v=>v.trim())}));
    },"Merge"));
    root.append(form("Split selected receipts into a new case",[{name:"title"},{name:"evidence",label:"Evidence IDs separated by commas"}],async input=>{
      const result=await api("/api/workspace/cases/"+id+"/split",json({...input,evidence:input.evidence.split(",").map(v=>v.trim())}));
      await loadCases();await openCase(result.case_id);
    },"Split"));
    const exports=document.createElement("div");exports.className="inline";
    const appendix = document.createElement("input");
    appendix.type = "checkbox";
    const appendixLabel = el("label", "Include the full evidence appendix in PDF and Word");
    appendixLabel.prepend(appendix);
    root.append(appendixLabel);
    for(const format of ["pdf","docx","json","csv","stix","package"]) {
      const button=el("button","Export "+format.toUpperCase());
      const section=["pdf","docx"].includes(format)?"report":"export";
      const route = "/api/workspace/cases/"+id+"/"+section+"/"+format;
      button.addEventListener("click",()=>download(route+(section==="report"?"?appendix="+appendix.checked:""),
        "case-"+id+"."+({package:"zip",stix:"json"}[format]||format)).catch(error=>status(error.message)));
      exports.append(button);
    }
    root.append(exports);
    root.append(form("Investigator sign-off",[{name:"statement",label:"Approval statement"}],async input=>{
      const snapshot=await api("/api/workspace/cases/"+id+"/snapshot");
      await api("/api/workspace/cases/"+id+"/signoff",json({...input,snapshot_sha256:snapshot.snapshot_sha256}));
    },"Sign current snapshot"));
  }
  document.getElementById("refresh-dashboard").addEventListener("click",()=>refresh().catch(error=>status(error.message)));
  document.addEventListener("xeye:signed-in",()=>refresh().catch(error=>status(error.message)));
  document.addEventListener("xeye:case",event=>detail(event.detail.id).catch(error=>status(error.message)));
  document.addEventListener("xeye:signed-out",()=>{active="";root.replaceChildren();dashboard.replaceChildren();});
}());

