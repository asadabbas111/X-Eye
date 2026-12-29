"use strict";

const analysisState = {request: null, timer: null};
const analysisForm = get("ask-evidence");
const analysisQuestion = get("analysis-question");
const analysisPrompts = [...document.querySelectorAll("[data-analysis-prompt]")];
const analysisControls = [get("ask-analysis"), get("run-analysis"), get("run-summary"), ...analysisPrompts];

function analysisElement(tag, className, text = "") {
  const element = textElement(tag, text);
  element.className = className;
  return element;
}

function analysisFeedback(state, message, percent = 0) {
  get("analysis-feedback").dataset.state = state;
  get("analysis-status").textContent = message;
  const busy = state === "working";
  const progress = get("analysis-progress");
  const percentLabel = get("analysis-percent");
  progress.value = percent;
  progress.hidden = percentLabel.hidden = !busy;
  percentLabel.textContent = percent + "%";
  get("analysis-results").setAttribute("aria-busy", String(busy));
  for (const control of analysisControls) control.disabled = busy;
  analysisQuestion.readOnly = busy;
}

function resetAnalysis(item) {
  clearTimeout(analysisState.timer);
  analysisState.request = null;
  get("local-analysis").hidden = !item;
  const restricted = item?.archived || item?.role === "reviewer";
  get("analysis-tools").hidden = Boolean(restricted);
  const access = get("analysis-case-access");
  access.hidden = !restricted;
  access.textContent = item?.archived ? "This case is archived. Reopen it to run an analysis." :
    "An investigator or custodian can run local analysis for this case.";
  analysisForm.reset();
  get("analysis-results").replaceChildren();
  get("analysis-report-link").hidden = true;
  analysisFeedback("idle", "Search or run an analysis to see cited evidence here.");
}

document.addEventListener("xeye:case", (event) => resetAnalysis(event.detail));
document.addEventListener("xeye:signed-out", () => resetAnalysis(null));

function analysisSource(citation) {
  const location = citation.location || {};
  const paths = (location.container || []).map((member) => member.path || member).filter(Boolean);
  if (!paths.length && location.path && location.path !== citation.filename) paths.push(location.path);
  const source = analysisElement("div", "analysis-source");
  source.append(analysisElement("p", "analysis-source-path", [citation.filename, ...paths].join(" / ")));

  const details = analysisElement("details", "analysis-provenance");
  details.append(textElement("summary", "Source details"));
  const metadata = analysisElement("dl", "analysis-metadata");
  const disk = location.container?.find((member) => member?.partition_offset != null);
  for (const [term, value] of [
    ["Line", location.line], ["Page", location.page], ["Record", location.record_id],
    ["Inode", disk?.inode], ["Disk byte offset", disk?.disk_offset],
    ["Artifact ID", citation.artifact_id], ["SHA-256", citation.sha256],
  ]) {
    if (value == null || value === "") continue;
    metadata.append(textElement("dt", term), textElement("dd", value));
  }
  const raw = analysisElement("details", "analysis-raw-location");
  raw.append(textElement("summary", "Raw location"), textElement("code", JSON.stringify(location)));
  details.append(metadata, raw);
  source.append(details);

  if (citation.public_source) {
    const publicSource = citation.public_source;
    const url = publicSource.revision_url || publicSource.source_url;
    if (/^https?:\/\//i.test(url)) {
      const link = textElement("a", "Open cited public report");
      link.href = url;
      link.target = "_blank";
      link.rel = "noopener noreferrer";
      source.append(link, textElement("small", [publicSource.credibility, publicSource.retrieved_at].filter(Boolean).join(" · ")));
    }
  }
  return source;
}

function analysisEvidence(citation, index) {
  const item = analysisElement("article", "analysis-evidence");
  const heading = analysisElement("div", "analysis-evidence-head");
  const kind = citation.artifact_type === "ocr_text" ? "Image text (OCR)" :
    citation.category === "Search match" && citation.artifact_type ?
      citation.artifact_type.replaceAll("_", " ") : citation.category;
  heading.append(textElement("h4", "Evidence " + (index + 1)));
  if (kind) heading.append(analysisElement("span", "analysis-kind", kind));
  const quote = citation.quote + (citation.excerpt_truncated ? " …" : "");
  item.append(heading, analysisElement("blockquote", "analysis-quote", quote), analysisSource(citation));
  return item;
}

function analysisFinding(claim, runId) {
  const item = analysisElement("details", "analysis-finding");
  item.open = claim.kind === "answer" || claim.kind === "summary";
  item.append(textElement("summary", claim.statement));
  item.append(analysisElement("p", "analysis-finding-score", [
    claim.kind, [claim.model, claim.version].filter(Boolean).join(" "),
    (claim.score_type || "confidence").replaceAll("_", " ") + " " + Math.round(claim.confidence * 100) + "%",
  ].filter(Boolean).join(" · ")));
  for (const citation of claim.citations) {
    item.append(analysisElement("blockquote", "analysis-quote", citation.quote), analysisSource(citation));
  }
  if (claim.kind === "triage" && claim.citations.length) {
    const contributions = Object.entries(claim.shap || {})
      .sort((a, b) => Math.abs(b[1]) - Math.abs(a[1]))
      .map(([label, value]) => label.replaceAll("_", " ") + " " + value.toFixed(2));
    if (contributions.length) {
      const factors = analysisElement("details", "analysis-provenance");
      factors.append(textElement("summary", "Model factors (SHAP log-odds)"), textElement("p", contributions.join(" · ")));
      item.append(factors);
    }

    const buttons = analysisElement("div", "analysis-actions");
    for (const [label, relevant] of [["Relevant", true], ["Not relevant", false]]) {
      const button = textElement("button", label);
      button.type = "button";
      button.addEventListener("click", async () => {
        for (const control of buttons.children) control.disabled = true;
        try {
          await api("/api/ai/runs/" + encodeURIComponent(runId) + "/feedback", {
            method: "PUT", headers: {"Content-Type": "application/json"},
            body: JSON.stringify({artifact_id: claim.citations[0].artifact_id, relevant}),
          });
          button.textContent = "Saved";
          for (const control of buttons.children) control.disabled = control === button;
        } catch (error) {
          for (const control of buttons.children) control.disabled = false;
          if (item.isConnected) analysisFeedback("error", error.message);
        }
      });
      buttons.append(button);
    }
    item.append(buttons);
  }
  return item;
}

function renderAnalysis(runId, report) {
  const mount = get("analysis-results");
  mount.replaceChildren();
  const highlights = report.evidence_highlights || [];
  const claims = report.claims || [];
  const excluded = report.excluded_evidence_ids?.length ? " Some originals failed verification and were excluded." : "";
  const search = report.status === "matches_found";
  const limit = report.scope_limited ? (search ? " Results are limited. Narrow the search by file name, date, or phrase." :
    " The selection limit was reached.") : "";

  if (report.status === "insufficient_evidence" && !highlights.length) {
    analysisFeedback("empty", (report.message || "No matching evidence was found.") +
      " Results cover the indexed material." + limit + excluded);
    return;
  }
  const count = highlights.length;
  const description = search ? count + " verified evidence " + (count === 1 ? "match" : "matches") + "." :
    claims.length + " AI findings and " + count + " marked excerpts from " + report.scope_artifacts + " verified artifacts.";
  analysisFeedback("ready", description + limit + excluded);
  if (highlights.length) {
    const grid = analysisElement("div", "analysis-matches");
    grid.append(...highlights.map(analysisEvidence));
    mount.append(grid);
    get("analysis-report-link").hidden = false;
  }
  if (claims.length) {
    const findings = analysisElement("div", "analysis-findings");
    findings.append(textElement("h4", "AI findings"), ...claims.map((claim) => analysisFinding(claim, runId)));
    mount.append(findings);
  }
}

async function pollAnalysis(request) {
  if (analysisState.request !== request || !state.token) return;
  try {
    const result = await api("/api/ai/runs/" + encodeURIComponent(request.id));
    if (analysisState.request !== request) return;
    if (result.status === "failed") {
      analysisState.request = null;
      analysisFeedback("error", result.error_code || "The local worker could not finish this analysis.");
    } else if (result.result) {
      renderAnalysis(request.id, result.result);
      analysisState.request = null;
    } else {
      const message = result.status === "queued" ? "Waiting for the local worker." : "Analyzing verified evidence.";
      analysisFeedback("working", message, result.progress);
      analysisState.timer = setTimeout(() => pollAnalysis(request), 1000);
    }
  } catch (error) {
    if (analysisState.request !== request) return;
    analysisState.request = null;
    analysisFeedback("error", error.message);
  }
}

async function requestAnalysis(mode, question) {
  if (!state.caseId || !state.token || analysisState.request) return;
  const request = {caseId: state.caseId, id: ""};
  analysisState.request = request;
  get("analysis-results").replaceChildren();
  get("analysis-report-link").hidden = true;
  analysisFeedback("working", "Submitting to the local worker.");
  try {
    const run = await api("/api/cases/" + encodeURIComponent(request.caseId) + "/ai", {
      method: "POST", headers: {"Content-Type": "application/json"}, body: JSON.stringify({mode, question}),
    });
    if (analysisState.request !== request) return;
    request.id = run.run_id;
    await pollAnalysis(request);
  } catch (error) {
    if (analysisState.request !== request) return;
    analysisState.request = null;
    analysisFeedback("error", error.message);
  }
}

for (const prompt of analysisPrompts) {
  prompt.addEventListener("click", () => {
    analysisQuestion.value = prompt.dataset.analysisPrompt;
    analysisQuestion.focus();
  });
}

get("run-analysis").addEventListener("click", () => requestAnalysis("analysis"));
get("run-summary").addEventListener("click", () => requestAnalysis("summary"));
analysisForm.addEventListener("submit", (event) => {
  event.preventDefault();
  const question = analysisQuestion.value.trim();
  if (!question) {
    analysisFeedback("error", "Enter a search or question.");
    analysisQuestion.focus();
    return;
  }
  requestAnalysis("qa", question);
});
