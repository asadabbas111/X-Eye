"use strict";

const researchState = {results: [], lookup: "", timer: null, searched: ""};
const researchStatus = (value) => { get("research-status").textContent = value; };

function publicLink(label, url) {
  const anchor = textElement("a", label);
  if (typeof url === "string" && url.startsWith("https://")) {
    anchor.href = url;
    anchor.rel = "noopener noreferrer";
    anchor.target = "_blank";
  }
  return anchor;
}

async function researchHealth() {
  const data = await api("/api/research/status");
  get("research-online").hidden = !data.live_enabled;
  const mount = get("research-health-list");
  mount.replaceChildren();
  if (data.snapshot) {
    mount.append(textElement("p", data.snapshot.indexed + " indexed public records · latest capture " + data.snapshot.created_at));
  } else {
    mount.append(textElement("p", "Load a knowledge snapshot to use offline search."));
  }
  const list = document.createElement("ul");
  for (const source of data.sources) {
    const item = textElement("li", source.label + " · " + source.state.replaceAll("_", " ") + " · " +
      source.detail + " · robots " + source.robots.replaceAll("_", " "));
    item.append(textElement("small", source.license + (source.checked_at ? " · " + source.checked_at : "")));
    list.append(item);
  }
  mount.append(list);
}

function renderResearch() {
  const mount = get("research-results");
  mount.replaceChildren();
  const category = get("research-category").value;
  const visible = researchState.results.filter((item) => !category || item.category === category);
  if (get("research-order").value === "published") {
    visible.sort((a, b) => (b.published_at || "").localeCompare(a.published_at || ""));
  }
  get("research-controls").hidden = !researchState.results.length;
  get("research-visible-count").textContent = visible.length + " of " + researchState.results.length + " records shown";
  for (const item of visible) {
    const node = document.createElement("article");
    node.className = "research-result";
    const heading = document.createElement("h2");
    heading.append(publicLink(item.title, item.revision_url || item.url));
    node.append(heading);
    node.append(textElement("small", [item.category, item.attribution, item.credibility,
      item.published_at ? "Published " + item.published_at.slice(0, 10) : "Publication date unavailable"].filter(Boolean).join(" · ")));
    const details = document.createElement("details");
    details.append(textElement("summary", "Captured source and technical details"));
    if (item.brief?.length) {
      const brief = document.createElement("dl");
      brief.className = "research-brief";
      for (const part of item.brief) {
        brief.append(textElement("dt", part.label), textElement("dd", part.excerpt));
      }
      node.append(brief);
      if (item.text) details.append(textElement("p", item.text));
    } else if (item.text) node.append(textElement("p", item.text));
    details.append(textElement("small", "Source captured " + item.retrieved_at));
    node.append(details);
    if (item.indicators.length) details.append(textElement("p", "Reported indicators · " +
      item.indicators.slice(0, 8).map(row => row.value).join(", ")));
    if (item.entities.length) details.append(textElement("small", "Candidate entities · " +
      item.entities.slice(0, 4).map(row => row.value + " (" + row.type + ")").join(", ")));
    const license = document.createElement("small");
    license.append(publicLink(item.license, item.terms_url));
    license.append(document.createTextNode(" · SHA-256 " + item.content_sha256));
    details.append(license);
    for (const alternative of item.related_sources) {
      const line = document.createElement("small");
      line.append(document.createTextNode("Related source · " + alternative.credibility + " · "));
      line.append(publicLink(alternative.title, alternative.url));
      node.append(line);
    }
    const button = textElement("button", "Add to open case");
    button.type = "button";
    button.disabled = !state.caseId || state.role === "reviewer";
    button.addEventListener("click", async () => {
      const caseId = state.caseId;
      button.disabled = true;
      try {
        const receipt = await api("/api/research/import", {
          method: "POST", headers: {"Content-Type": "application/json"},
          body: JSON.stringify({case_id: caseId, document_id: item.id}),
        });
        researchStatus(receipt.existing ? "This public source is already attached." : "Public capture attached and queued for extraction.");
        if (state.caseId === caseId && state.view === "evidence") await loadRecords();
      } catch (error) { researchStatus(error.message); }
      finally { button.disabled = false; }
    });
    node.append(button);
    mount.append(node);
  }
}

async function searchResearch(query, includeReferences) {
  const output = await api("/api/research/search", {
    method: "POST", headers: {"Content-Type": "application/json"},
    body: JSON.stringify({query, include_references: includeReferences}),
  });
  researchState.searched = query;
  researchState.results = output.items;
  const category = get("research-category");
  category.replaceChildren(new Option("All record types", ""), ...[...new Set(output.items.map((item) => item.category))]
    .sort().map((value) => new Option(value, value)));
  renderResearch();
  researchStatus(output.items.length ? output.items.length + " matching public records." :
    (output.snapshot ? "No matching records in this snapshot." : "Load a knowledge snapshot before searching."));
}

async function pollPublicLookup() {
  const lookupId = researchState.lookup;
  if (!lookupId || !state.token) return;
  const job = await api("/api/research/live/" + encodeURIComponent(lookupId));
  if (researchState.lookup !== lookupId) return;
  if (job.status === "failed") {
    researchStatus("Public collection failed. Your offline snapshot remains available.");
    await researchHealth();
  } else if (job.indexed && job.status !== "queued" && job.status !== "running") {
    await researchHealth();
    const form = get("research-search");
    await searchResearch(researchState.searched || form.elements.query.value || get("research-live").elements.public_topic.value,
      form.elements.references.checked);
  } else {
    researchStatus(job.snapshot_id ? "Public capture received. Waiting for the offline indexer." : "Waiting for the connected collector.");
    researchState.timer = setTimeout(() => pollPublicLookup().catch(error => researchStatus(error.message)), 1600);
  }
}

submit("research-search", async (form, data) => searchResearch(data.get("query"), data.has("references")));
get("research-category").addEventListener("change", renderResearch);
get("research-order").addEventListener("change", renderResearch);
submit("research-live", async (form, data) => {
  const job = await api("/api/research/live", {
    method: "POST", headers: {"Content-Type": "application/json"},
    body: JSON.stringify({public_topic: data.get("public_topic"), confirmed: data.has("confirm")}),
  });
  clearTimeout(researchState.timer);
  researchState.lookup = job.id;
  await pollPublicLookup();
});

document.addEventListener("xeye:signed-in", () => researchHealth().catch(error => researchStatus(error.message)));
document.addEventListener("xeye:case", renderResearch);
get("logout").addEventListener("click", () => {
  clearTimeout(researchState.timer);
  researchState.results = [];
  researchState.lookup = researchState.searched = "";
  renderResearch();
  researchStatus("");
});
