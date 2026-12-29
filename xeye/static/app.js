"use strict";

const get = (id) => document.getElementById(id);
const state = {token: "", caseId: "", role: "", batchId: "", view: "evidence", next: null, casesNext: null, poll: null};

function textElement(tag, value) {
  const element = document.createElement(tag);
  element.textContent = value;
  return element;
}

function status(message) {
  get("status").textContent = message;
}

async function api(path, init = {}) {
  const headers = new Headers(init.headers);
  if (state.token) headers.set("Authorization", "Bearer " + state.token);
  const response = await fetch(path, {...init, headers, cache: "no-store"});
  if (response.status === 204) return null;
  if (!response.ok) {
    const body = await response.json().catch(() => ({}));
    throw new Error(typeof body.detail === "string" ? body.detail : "Request failed");
  }
  return response.json();
}

function submit(id, action) {
  get(id).addEventListener("submit", async (event) => {
    event.preventDefault();
    const button = event.currentTarget.querySelector("button");
    const form = event.currentTarget;
    button.disabled = true;
    try { await action(form, new FormData(form)); }
    catch (error) { status(error.message); }
    finally { button.disabled = false; }
  });
}

async function loadCases(append = false) {
  const path = "/api/cases" + (append && state.casesNext ? "?after=" + encodeURIComponent(state.casesNext) : "");
  const page = await api(path);
  if (!append) get("cases").replaceChildren();
  for (const item of page.items) {
    const li = document.createElement("li");
    const button = textElement("button", item.title + (item.archived ? " (archived)" : ""));
    button.type = "button";
    button.addEventListener("click", () => openCase(item.id).catch((error) => status(error.message)));
    li.append(button);
    get("cases").append(li);
  }
  state.casesNext = page.next_cursor;
  get("more-cases").hidden = !state.casesNext;
}

async function openCase(caseId) {
  const item = await api("/api/cases/" + encodeURIComponent(caseId));
  state.caseId = caseId;
  state.role = item.role;
  state.batchId = "";
  clearTimeout(state.poll);
  get("batch").hidden = true;
  get("detail").hidden = false;
  get("upload").hidden = item.archived || item.role === "reviewer";
  get("memory-ingest").hidden = get("upload").hidden;
  get("case-title").textContent = item.title;
  document.dispatchEvent(new CustomEvent("xeye:case", {detail: item}));
  status("");
  await selectView("evidence");
}

async function selectView(view) {
  state.view = view;
  document.querySelectorAll("[data-view]").forEach((button) => button.setAttribute("aria-pressed", String(button.dataset.view === view)));
  await loadRecords();
}

function makeTable(headings) {
  const table = document.createElement("table");
  const row = table.createTHead().insertRow();
  for (const label of headings) {
    const heading = textElement("th", label);
    heading.scope = "col";
    row.append(heading);
  }
  table.createTBody();
  return table;
}

function appendRecord(body, entry, view) {
  const row = body.insertRow();
  if (view === "evidence") {
    row.insertCell().textContent = entry.filename;
    const processing = row.insertCell();
    processing.textContent = entry.status + " · " + entry.progress + "%";
    if (entry.media_bytes_read != null) {
      processing.append(textElement("small", (entry.media_bytes_read / 1048576).toFixed(1) + " MiB read"));
    }
    const detail = [entry.duplicate_of ? "Duplicate in this case" : "", entry.error_code, ...entry.warnings].filter(Boolean).join(" · ");
    if (detail) processing.append(textElement("small", detail));
    if (entry.status === "failed" && !get("upload").hidden) {
      const button = textElement("button", "Retry processing");
      button.type = "button";
      button.addEventListener("click", async () => {
        const caseId = state.caseId;
        button.disabled = true;
        try {
          const run = await api("/api/evidence/" + encodeURIComponent(entry.id) + "/runs", {method: "POST"});
          if (state.caseId !== caseId) return;
          state.batchId = "";
          clearTimeout(state.poll);
          get("batch").hidden = true;
          status("Processing queued using the copy in the Evidence Vault.");
          await pollEvidenceRun(caseId, run.job_id);
        } catch (error) {
          if (state.caseId === caseId) status(error.message);
        } finally {
          button.disabled = false;
        }
      });
      processing.append(button);
    }
    const digest = row.insertCell();
    digest.textContent = entry.sha256;
    digest.append(textElement("small", "MD5 " + entry.md5));
    return;
  }
  row.insertCell().textContent = view === "timeline" ? entry.timestamp : entry.type;
  const value = row.insertCell();
  value.textContent = entry.value;
  if (entry.type === "encrypted_archive" && state.role !== "reviewer") {
    const form = document.createElement("form");
    const password = document.createElement("input");
    password.type = "password";
    password.autocomplete = "off";
    password.required = true;
    password.maxLength = 1024;
    password.setAttribute("aria-label", "Archive password");
    const button = textElement("button", "Retry with password");
    form.append(password, button);
    form.addEventListener("submit", async (event) => {
      event.preventDefault();
      button.disabled = true;
      const body = JSON.stringify({password: password.value});
      password.value = "";
      status("Retrying archive analysis…");
      try {
        const result = await api("/api/evidence/" + encodeURIComponent(entry.source_evidence_id) + "/archive-password", {
          method: "POST", headers: {"Content-Type": "application/json"}, body,
        });
        status(result.status !== "succeeded" ? "Archive analysis failed." :
          result.archive_status === "locked" ? "An archive still needs a password." : "Archive analysis completed.");
        await loadRecords();
      } catch (error) { status(error.message); }
      finally { button.disabled = false; }
    });
    value.append(form);
  }
  if (entry.pii) value.append(textElement("small", "PII flagged"));
  if (view === "timeline" && entry.original_timezone) value.append(textElement("small", "Source timezone " + entry.original_timezone));
  const source = row.insertCell();
  source.textContent = entry.filename + " · " + entry.source_evidence_id;
  source.append(textElement("small", JSON.stringify(entry.location)));
  if (entry.public_source) {
    source.append(textElement("small", "Public source · " + entry.public_source.credibility +
      " · retrieved " + entry.public_source.retrieved_at + " · capture " + entry.public_source.content_sha256));
    const reference = textElement("a", "Public report");
    reference.href = entry.public_source.source_url;
    reference.rel = "noopener noreferrer";
    reference.target = "_blank";
    source.append(reference);
  }
  const method = row.insertCell();
  method.textContent = entry.extraction_method + " · " + Math.round(entry.confidence * 100) + "%";
  method.append(textElement("small", "SHA-256 " + entry.sha256));
}

async function loadRecords(append = false) {
  if (!state.caseId) return;
  const {view, caseId} = state;
  const param = view === "evidence" ? "after" : "cursor";
  const path = "/api/cases/" + encodeURIComponent(caseId) + "/" + view;
  const page = await api(path + (append && state.next ? "?" + param + "=" + encodeURIComponent(state.next) : ""));
  if (caseId !== state.caseId || view !== state.view) return;
  const mount = get("records");
  const headings = view === "evidence" ? ["File", "Processing", "Integrity hashes"]
    : [view === "timeline" ? "UTC time" : "Type", "Observation", "Source and location", "Method and confidence"];
  let table = append && mount.querySelector("table");
  if (!table) {
    table = makeTable(headings);
    mount.replaceChildren(table);
  }
  for (const entry of page.items) appendRecord(table.tBodies[0], entry, view);
  if (!table.tBodies[0].rows.length) mount.replaceChildren(textElement("p", "No records in this view."));
  state.next = page.next_cursor;
  get("more-records").hidden = !state.next;
}

async function pollEvidenceRun(caseId, jobId) {
  if (state.caseId !== caseId || !state.token) return;
  try {
    const run = await api("/api/jobs/" + encodeURIComponent(jobId));
    if (state.caseId !== caseId) return;
    if (state.view === "evidence") await loadRecords();
    if (run.status === "succeeded") status("Evidence processing finished.");
    else if (run.status === "failed") status("Evidence processing failed. See the Evidence row for details.");
    else state.poll = setTimeout(() => pollEvidenceRun(caseId, jobId), 2000);
  } catch (error) {
    if (state.caseId === caseId) status(error.message);
  }
}

async function pollBatch() {
  const batchId = state.batchId;
  if (!batchId) return;
  try {
    const report = await api("/api/batches/" + encodeURIComponent(batchId));
    if (state.batchId !== batchId) return;
    get("batch-progress").value = report.progress;
    get("batch-items").replaceChildren(...report.items.map((item) =>
      textElement("li", item.filename + " · " + item.status + " · " + item.progress + "%" +
        ((item.error_code || item.job_error) ? " · " + (item.error_code || item.job_error) : ""))));
    await loadRecords();
    if (report.progress < 100 && state.batchId === batchId) {
      state.poll = setTimeout(pollBatch, 1200);
    }
  } catch (error) { status(error.message); }
}

submit("login", async (form, data) => {
  const session = await api("/api/session", {method: "POST", headers: {"Content-Type": "application/json"},
    body: JSON.stringify(Object.fromEntries(data))});
  state.token = session.token;
  form.reset();
  get("login-panel").hidden = true;
  get("workspace").hidden = false;
  get("logout").hidden = false;
  document.dispatchEvent(new Event("xeye:signed-in"));
  await loadCases();
  status("");
});

submit("new-case", async (form, data) => {
  const item = await api("/api/cases", {method: "POST", headers: {"Content-Type": "application/json"},
    body: JSON.stringify(Object.fromEntries(data))});
  form.reset();
  await loadCases();
  await openCase(item.id);
});

async function ingestEvidence(form, data) {
  const caseId = state.caseId;
  status("Uploading evidence. Keep this tab open until the upload finishes.");
  const report = await api("/api/cases/" + encodeURIComponent(caseId) + "/batches", {method: "POST", body: data});
  form.reset();
  if (caseId !== state.caseId) return;
  clearTimeout(state.poll);
  state.batchId = report.batch_id;
  get("batch").hidden = false;
  status("Evidence received. Keep the local worker running to process the batch.");
  await pollBatch();
}

submit("upload", ingestEvidence);
submit("memory-upload", ingestEvidence);

document.querySelectorAll("[data-view]").forEach((button) => button.addEventListener("click", () =>
  selectView(button.dataset.view).catch((error) => status(error.message))));
get("more-records").addEventListener("click", () => loadRecords(true).catch((error) => status(error.message)));
get("more-cases").addEventListener("click", () => loadCases(true).catch((error) => status(error.message)));
get("logout").addEventListener("click", async () => {
  try { await api("/api/session", {method: "DELETE"}); }
  catch (error) { status(error.message); }
  clearTimeout(state.poll);
  state.token = state.caseId = state.batchId = "";
  document.dispatchEvent(new Event("xeye:signed-out"));
  get("detail").hidden = true;
  get("workspace").hidden = true;
  get("login-panel").hidden = false;
  get("logout").hidden = true;
  status("");
});
