"use strict";
(function () {
  const make=(tag, cls, text)=>{const node=document.createElement(tag);if(cls)node.className=cls;if(text)node.textContent=text;return node;};
  const workspace=get("workspace");
  const originalHeader=document.querySelector("body > header");
  const logout=get("logout");
  const sidebar=make("aside","sidebar x-sidebar");
  sidebar.setAttribute("aria-label","Main navigation");
  const brand=make("div","brand");
  const logo=make("img","brand-image");logo.src="/static/x-eye-logo.png";logo.alt="X-Eye";
  const brandText=make("div");brandText.append(make("strong","","X-EYE"),make("span","","SEE THE HIDDEN TRUTH"));brand.append(logo,brandText);
  sidebar.append(brand,make("p","nav-section","INVESTIGATION"));
  const navigation=make("nav","navigation");
  const routes=[["dashboard","Overview","◫"],["cases","Case Library","▤"],["evidence","Evidence Vault","▣"],["analysis","AI Analysis","✧"],["research","Public Research","◎"],["inventory","Data, Models & Training","▦"],["reports","Reports & Exports","≡"],["settings","Settings & Access","⚙"]];
  const pages={};
  const navigationButtons={};
  const content=make("div","content-shell x-content");
  const topbar=make("div","topbar");
  const breadcrumb=make("div","crumb");breadcrumb.append(make("span","","X-EYE"),make("span","slash","/"));
  const currentTitle=make("strong","","Overview");breadcrumb.append(currentTitle);
  const topRight=make("div","top-right");
  const caseLabel=make("label","x-case-picker");caseLabel.append(make("span","","Current investigation"));
  const picker=make("select");picker.setAttribute("aria-label","Current investigation");caseLabel.append(picker);
  topRight.append(caseLabel,make("span","top-chip","LOCAL WORKSPACE"),logout);topbar.append(breadcrumb,topRight);
  const main=document.querySelector("main");
  originalHeader.remove();
  document.body.prepend(sidebar);
  main.before(content);content.append(topbar,main);
  workspace.replaceChildren(...Array.from(workspace.children));
  for(const [id,title,icon] of routes) {
    const button=make("button","nav-link");button.type="button";button.append(make("span","nav-ico",icon),make("span","",title));
    button.addEventListener("click",()=>route(id));navigation.append(button);navigationButtons[id]=button;
    const page=make("div","x-page");page.dataset.page=id;page.hidden=true;
    const heading=make("div","page-head");const titleGroup=make("div");titleGroup.append(make("p","kicker","X-EYE INVESTIGATION PLATFORM"),make("h1","",title));heading.append(titleGroup);
    page.append(heading);pages[id]=page;
  }
  sidebar.append(navigation);
  const bottom=make("div","side-bottom");const online=make("div","sidebar-status");online.append(make("span","online-dot"),make("b","","Local models connected"));bottom.append(online);sidebar.append(bottom);
  const collaboration=get("collaboration");
  const caseSection=document.querySelector('[aria-labelledby="cases-title"]');
  const research=document.querySelector('[aria-labelledby="research-title"]');
  const inventory=get("workspace-inventory");
  const detail=get("detail");
  const analysis=get("local-analysis");
  const manager=get("case-manager");
  const legacyDashboard=get("case-dashboard");
  const refresh=get("refresh-dashboard");
  const selectedHint=()=>make("p","x-hint","Choose an investigation in the top bar to work with its evidence and findings.");
  pages.cases.append(caseSection,manager);
  pages.evidence.append(selectedHint(),detail);
  pages.analysis.append(selectedHint(),analysis);
  pages.research.append(research);
  pages.inventory.append(inventory);
  pages.reports.append(selectedHint());
  pages.settings.append(legacyDashboard);
  collaboration.remove();
  const home=make("div");
  pages.dashboard.append(home);
  refresh.className="button secondary";refresh.textContent="Refresh overview";pages.dashboard.firstChild.append(refresh);
  workspace.replaceChildren(...Object.values(pages));
  let current="dashboard";
  function labelManager(){
    for(const child of manager.children){
      if(child.tagName==="H2"){child.dataset.section="heading";continue;}
      const title=child.querySelector("h3")?.textContent || "";
      child.dataset.section=title.includes("sign-off")||child.querySelector("button")?.textContent==="Export PDF"?"reports":
        "cases";
    }
  }
  new MutationObserver(labelManager).observe(manager,{childList:true});
  function route(id){
    if(id==="graph")id="inventory";
    if(!pages[id])id="dashboard";
    current=id;
    Object.entries(pages).forEach(([name,node])=>{node.hidden=name!==id;});
    Object.entries(navigationButtons).forEach(([name,node])=>{node.classList.toggle("active",name===id);node.setAttribute("aria-current",name===id?"page":"false");});
    currentTitle.textContent=routes.find(row=>row[0]===id)[1];
    if(["cases","reports"].includes(id)){pages[id].append(manager);manager.dataset.mode=id;labelManager();}
    if(id==="inventory"&&state.token)inventory.dispatchEvent(new Event("xeye:inventory-open"));
    if(id==="dashboard"&&state.token)refreshOverview().catch(error=>status(error.message));
    history.replaceState(null,"","#"+id);
    window.scrollTo({top:0,behavior:"instant"});
  }
  function action(label,target,primary=false){const button=make("button","button "+(primary?"primary":"secondary"),label);button.type="button";button.addEventListener("click",()=>route(target));return button;}
  async function refreshOverview(){
    const [dashboard,casePage]=await Promise.all([api("/api/workspace/dashboard"),api("/api/cases?limit=200")]);
    const cases=casePage.items;
    picker.replaceChildren();
    const blank=make("option","","Choose an investigation");blank.value="";picker.append(blank);
    for(const item of cases){const option=make("option","",item.title);option.value=item.id;picker.append(option);}
    picker.value=state.caseId;
    const receipts=await Promise.all(cases.map(item=>api("/api/cases/"+item.id+"/evidence?limit=200").catch(()=>({items:[]}))));
    home.replaceChildren();
    const hero=make("div","hero");
    const copy=make("div","hero-copy");copy.append(make("span","hero-overline","SEE THE HIDDEN TRUTH"),make("h2","","Every clue deserves a closer look."),make("p","","Your investigations, evidence, local AI and public research, connected in one workspace."));
    const buttons=make("div","hero-buttons");buttons.append(action("Start an investigation","cases",true),action("Find data and models","inventory"));copy.append(buttons);
    const art=make("div","hero-art");const image=make("img");image.src="/static/x-eye-logo.png";image.alt="X-Eye investigation platform";art.append(image);hero.append(copy,art);
    const stats=make("div","stat-grid");
    const active=dashboard.queue.filter(row=>row.status!=="failed").length;
    const values=[["INVESTIGATIONS",cases.length,"Cases in your workspace"],["EVIDENCE FILES",receipts.reduce((sum,page)=>sum+page.items.length,0),"Original evidence receipts"],["PROCESSING JOBS",active,"Queued or running jobs"],["LOCAL MODELS",Object.keys(dashboard.models).length,"Registered for local analysis"]];
    for(const [label,value,note] of values){const card=make("article","stat-card");card.append(make("span","stat-top",label),make("strong","",String(value)),make("small","",note));stats.append(card);}
    const grid=make("div","dashboard-grid");
    const recent=make("article","panel");recent.append(make("h3","","Recent investigations"));
    for(const item of cases.slice(0,6)){
      const row=make("div","case-list-row");const icon=make("span","case-id-mark","▤");const text=make("div","case-list-main");text.append(make("b","",item.title),make("small","",item.created_at.slice(0,10)));
      const open=make("button","table-action","Open");open.addEventListener("click",async()=>{await openCase(item.id);route("cases");picker.value=item.id;});row.append(icon,text,open);recent.append(row);
    }
    const queue=make("article","panel x-queue");queue.append(make("h3","","Processing & notifications"));
    const failed=dashboard.queue.filter(row=>row.status==="failed").length;
    queue.append(make("p","",active+" active processing jobs · "+failed+" failed jobs"));
    grid.append(recent,queue);
    home.append(hero,stats,grid);
  }
  picker.addEventListener("change",async()=>{if(!picker.value)return;try{await openCase(picker.value);if(current==="dashboard")route("cases");}catch(error){status(error.message);}});
  document.addEventListener("xeye:case",()=>{picker.value=state.caseId;document.body.classList.toggle("has-case",Boolean(state.caseId));});
  document.addEventListener("xeye:signed-in",()=>{document.body.classList.add("signed-in");route(location.hash.slice(1)||"dashboard");});
  document.addEventListener("xeye:signed-out",()=>{document.body.classList.remove("signed-in","has-case");});
  refresh.addEventListener("click",()=>refreshOverview().catch(error=>status(error.message)));
  window.addEventListener("hashchange",()=>{if(state.token)route(location.hash.slice(1));});
  route(location.hash.slice(1)||"dashboard");
}());

