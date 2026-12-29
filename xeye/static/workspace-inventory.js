"use strict";
(function () {
  const panel = get("workspace-inventory");
  const feedback = get("inventory-status");
  const content = get("inventory-content");
  const retry = get("inventory-retry");

  function section(title, intro) {
    const node = document.createElement("section");
    node.className = "panel inventory-panel";
    node.append(textElement("h2", title), textElement("p", intro));
    return node;
  }

  function addLocations(target, entries) {
    const list = document.createElement("dl");
    list.className = "inventory-locations";
    for (const entry of entries) {
      const row = document.createElement("div");
      row.append(textElement("dt", entry.label));
      const description = textElement("dd", entry.detail);
      if (!entry.available) description.append(textElement("small", "Local files missing or incomplete"));
      if (entry.path) {
        const location = document.createElement("div");
        location.className = "inventory-path";
        const copy = textElement("button", "Copy path");
        copy.type = "button";
        copy.setAttribute("aria-label", "Copy path for " + entry.label);
        const copyStatus = textElement("span", "");
        copyStatus.setAttribute("role", "status");
        copy.addEventListener("click", async () => {
          try {
            await navigator.clipboard.writeText(entry.path);
            copyStatus.textContent = "Path copied";
          } catch {
            copyStatus.textContent = "Select the path to copy it manually";
          }
        });
        location.append(textElement("code", entry.path), copy, copyStatus);
        description.append(location);
      }
      row.append(description);
      list.append(row);
    }
    target.append(list);
  }

  function render(data) {
    const storage = section("Where data is stored", "Paste a copied path into File Explorer to find it. Report exports download through your browser.");
    if (!data.show_paths) storage.querySelector("p").textContent = "Administrators can see the filesystem paths. Report exports download through your browser.";
    addLocations(storage, data.storage);

    const models = section("Local AI models", "X-Eye uses these installed components for local analysis. The registry shows the release version for each component.");
    addLocations(models, [data.model_folder, data.registry]);
    if (!data.models.length) models.append(textElement("p", "The local model package is missing or its registry could not be read."));
    for (const item of data.models) {
      const details = document.createElement("details");
      details.append(textElement("summary", item.name), textElement("p", item.detail),
        textElement("p", "Version " + item.version + (item.trained_at ? " · Release build " + item.trained_at.slice(0, 10) : "")));
      const list = document.createElement("ul");
      for (const file of item.files) {
        const row = document.createElement("li");
        row.append(textElement("code", file));
        list.append(row);
      }
      details.append(list);
      models.append(details);
    }

    const datasets = section("Training datasets", "These sources are used to prepare or evaluate the AI components. Evidence ingested into a case stays in the investigation workflow.");
    addLocations(datasets, [data.training_inputs, ...data.datasets]);

    const training = section("How training works", "The notebooks and scripts prepare inputs, train individual components, then assemble and evaluate a new model bundle. Live analysis uses the installed bundle. Training is run separately.");
    addLocations(training, data.training_resources);
    content.replaceChildren(storage, models, datasets, training);
  }

  async function load() {
    const token = state.token;
    retry.hidden = true;
    feedback.textContent = "Loading workspace inventory…";
    try {
      const data = await api("/api/workspace/data-models");
      if (state.token !== token) return;
      render(data);
      feedback.textContent = "";
    } catch {
      if (state.token !== token) return;
      feedback.textContent = "Could not load the workspace inventory.";
      retry.hidden = false;
    }
  }

  panel.addEventListener("xeye:inventory-open", load);
  retry.addEventListener("click", load);
  document.addEventListener("xeye:signed-out", () => {
    content.replaceChildren();
    feedback.textContent = "";
    retry.hidden = true;
  });
}());
