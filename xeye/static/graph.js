"use strict";

(function () {
  const h = React.createElement;
  const {useEffect, useMemo, useRef, useState} = React;
  const palette = ["#67e4ca", "#f6c272", "#9ab5ff", "#e9a4dd", "#d5de83", "#83cfeb"];
  const display = {ip: "IP", domain: "Domain", hash: "File / indicator hash", wallet: "Wallet",
    email: "Email", username: "Username", ssdeep: "Near-duplicate file", ttp: "ATT&CK technique",
    geo: "Country", point: "Coordinates", topic: "Reported malware or campaign name"};
  const blank = {minimum: "55", source: "", indicator: "", start: "", end: "", focus: ""};
  const empty = {nodes: [], edges: [], next: null};
  const emptyAssignments = {};
  const pending = "Open the relationship graph to load cases.";

  async function read(path, options = {}, filters = {}) {
    const parameters = new URLSearchParams(Object.entries(filters).filter((entry) => entry[1] !== ""));
    return api("/api/graph/" + path + (parameters.size ? "?" + parameters : ""), options);
  }

  function fitGraph(view) {
    if (!view || !view.elements().length) return;
    view.fit(view.elements(), 32);
    if (view.zoom() > 1.45) {
      view.zoom({level: 1.45, renderedPosition: {x: view.width() / 2, y: view.height() / 2}});
    }
  }

  function file(name, blob) {
    const url = URL.createObjectURL(blob);
    const anchor = document.createElement("a");
    anchor.href = url;
    anchor.download = name;
    anchor.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }

  function panelFrame(graph, assignments) {
    const cases = graph.nodes.filter((node) => node.kind === "Case");
    const others = graph.nodes.filter((node) => node.kind !== "Case");
    const neighbors = new Map(cases.map((node) => [node.id, []]));
    for (const edge of graph.edges) {
      if (edge.kind === "possible_link") {
        neighbors.get(edge.source)?.push(edge.target);
        neighbors.get(edge.target)?.push(edge.source);
      }
    }
    const components = [];
    const visited = new Set();
    for (const item of cases) {
      if (visited.has(item.id)) continue;
      const members = [item.id];
      visited.add(item.id);
      for (let index = 0; index < members.length; index += 1) {
        for (const next of neighbors.get(members[index]) || []) {
          if (!visited.has(next)) {
            visited.add(next);
            members.push(next);
          }
        }
      }
      components.push(members);
    }
    const columns = Math.max(1, Math.ceil(Math.sqrt(components.length * 1.45)));
    const positions = new Map();
    const componentLocations = new Map();
    components.forEach((members, index) => {
      const cx = index % columns * 296;
      const cy = Math.floor(index / columns) * 180;
      members.forEach((id, position) => {
        const angle = Math.PI * 2 * position / members.length;
        const radius = members.length > 1 ? Math.min(125, 52 + members.length * 4) : 0;
        positions.set(id, {x: cx + Math.cos(angle) * radius, y: cy + Math.sin(angle) * radius});
        componentLocations.set(id, {x: cx, y: cy});
      });
    });
    const tally = new Map();
    others.forEach((node) => {
      const center = positions.get(node.owner) || {x: 0, y: 0};
      const count = tally.get(node.owner) || 0;
      const angle = count * 2.39996;
      const radius = 55 + Math.sqrt(count) * 13;
      positions.set(node.id, {x: center.x + radius * Math.cos(angle), y: center.y + radius * Math.sin(angle)});
      tally.set(node.owner, count + 1);
    });
    const campaignNodes = graph.nodes.filter((node) => node.kind === "Campaign");
    campaignNodes.forEach((node) => {
      const member = graph.edges.find((edge) => edge.source === node.id)?.target;
      const center = componentLocations.get(member) || {x: 0, y: 0};
      positions.set(node.id, {x: center.x, y: center.y - 56});
    });
    const clusterOrder = new Map([...new Set(Object.values(assignments))].sort().map((id, index) => [id, index]));
    const color = (id) => {
      if (!id) return palette[0];
      return palette[((clusterOrder.get(id) ?? -1) + 1) % palette.length];
    };
    return [
      ...graph.nodes.map((node) => ({data: {...node, canvasLabel: node.kind === "Campaign" ? "Candidate campaign" : node.label, shade: node.kind === "Case" ?
        color(assignments[node.id]) : node.kind === "Campaign" ? color(node.id) : "#849cb4"}, position: positions.get(node.id)})),
      ...graph.edges.map((edge) => ({data: edge, classes: edge.kind === "possible_link" ? "match" : "detail"})),
    ];
  }

  function Canvas({graph, assignments, graphRef, pickEdge, pickNode}) {
    const target = useRef(null);
    const handlers = useRef({pickEdge, pickNode});
    handlers.current = {pickEdge, pickNode};
    useEffect(() => {
      if (typeof cytoscape !== "function") return;
      const graphView = cytoscape({container: target.current, elements: [],
        minZoom: .08, maxZoom: 3, wheelSensitivity: .20, pixelRatio: 1,
        textureOnViewport: true, hideEdgesOnViewport: true,
        style: [
          {selector: "node", style: {"background-color": "data(shade)", color: "#263448", width: 18, height: 18,
            label: "data(canvasLabel)", "min-zoomed-font-size": 9, "text-max-width": 110, "text-wrap": "ellipsis",
            "font-size": 12, "text-valign": "bottom", "text-margin-y": 6}},
          {selector: 'node[kind = "Evidence"]', style: {shape: "round-rectangle", width: 14, height: 12,
            "text-valign": "top", "text-margin-y": -6}},
          {selector: 'node[kind = "Indicator"]', style: {shape: "diamond", width: 11, height: 11}},
          {selector: 'node[kind = "Entity"]', style: {shape: "triangle", width: 12, height: 12}},
          {selector: 'node[kind = "Campaign"]', style: {shape: "hexagon", width: 25, height: 25}},
          {selector: "edge", style: {width: 1, "curve-style": "haystack", "line-color": "#405974", opacity: .78}},
          {selector: ".match", style: {width: "mapData(score, 0, 100, 1.4, 4)", "line-color": "#7aced1"}},
          {selector: ":selected", style: {"border-color": "#fff", "border-width": 2,
            "line-color": "#ffde91", opacity: 1}},
        ],
      });
      graphRef.current = graphView;
      graphView.on("tap", "edge", (event) => handlers.current.pickEdge(event.target.data()));
      graphView.on("tap", "node", (event) => handlers.current.pickNode(event.target.data()));
      const resize = new ResizeObserver(() => graphView.resize());
      resize.observe(target.current);
      return () => { resize.disconnect(); graphView.destroy(); graphRef.current = null; };
    }, []);
    useEffect(() => {
      const graphView = graphRef.current;
      if (!graphView) return;
      graphView.batch(() => {
        graphView.elements().remove();
        graphView.add(panelFrame(graph, assignments));
      });
      fitGraph(graphView);
    }, [graph, assignments]);
    return typeof cytoscape === "function" && h("div", {className: "graph-canvas", ref: target, role: "img", "aria-label": "Interactive case relationship network"});
  }

  function Source({item}) {
    const cite = item.citation;
    const location = JSON.stringify(cite.location);
    return h("div", {className: "graph-source"},
      h("strong", null, item.value),
      h("span", null, item.classification + " · " + cite.method + (cite.version ? " " + cite.version : "")),
      typeof cite.confidence === "number" && h("span", null, "Source confidence " + Math.round(100 * cite.confidence) + "%"),
      cite.pii && h("span", null, "Flagged personal data"),
      cite.source_url ? h("a", {href: cite.source_url, target: "_blank", rel: "noopener noreferrer"}, cite.filename) :
        cite.evidence_id && !cite.evidence_id.startsWith("public:") ?
          h("span", null, cite.filename + " · Evidence " + cite.evidence_id) : h("span", null, cite.filename),
      cite.artifact_id && h("span", null, "Artifact " + cite.artifact_id),
      cite.retrieved_at && h("span", null, "Retrieved " + cite.retrieved_at),
      h("span", null, "Location " + location + (cite.text_span ? " · characters " + cite.text_span.join("–") : "")),
      h("code", null, "SHA-256 " + cite.sha256));
  }

  function EdgeDetails({edge, update, message}) {
    if (!edge) return null;
    async function review(decision) {
      try {
        await read("edge/" + edge.id + "/review", {method: "POST", headers: {"Content-Type": "application/json"},
          body: JSON.stringify({decision, fingerprint: edge.fingerprint})});
        update(await read("edge/" + edge.id));
        message("Review saved.");
      } catch (error) { message(error.message); }
    }
    return h("section", {className: "graph-detail", "aria-label": "Link explanation"},
      h("h3", null, "Why these cases are linked"),
      h("p", null, edge.reason),
      h("p", null, "Link inference " + edge.score.toFixed(1) + " / 100 · " + edge.model + " " + edge.model_version),
      h("div", {className: "graph-actions"},
        h("button", {disabled: !edge.review_allowed, onClick: () => review("confirm")}, "Confirm link"),
        h("button", {disabled: !edge.review_allowed, onClick: () => review("reject")}, "Reject link"),
        edge.review && h("span", null, "Your review: " + edge.review.decision + (edge.review.current ? "" : " (prior evidence)"))),
      edge.contributions.map((entry) =>
        h("details", {key: entry.signal, open: entry.signal === "exact"},
          h("summary", null, entry.signal + " · " + entry.baseline_points.toFixed(1) + " baseline points" +
            (entry.log_odds === undefined ? "" : " · " + entry.log_odds.toFixed(2) + " log-odds")),
          entry.items.map((item, index) => h("div", {className: "graph-pair", key: index},
            h("p", null, item.method),
            h(Source, {item: item.left}), h(Source, {item: item.right}))))));
  }

  function Field({label, children}) { return h("label", null, label, children); }

  function RelationshipGraph() {
    const [filters, setFilters] = useState(blank);
    const [loading, setLoading] = useState(false);
    const [base, setBase] = useState(empty);
    const [extras, setExtras] = useState({});
    const [edge, setEdge] = useState(null);
    const [selected, setSelected] = useState(null);
    const [analysis, setAnalysis] = useState(null);
    const [choices, setChoices] = useState([]);
    const [message, setMessage] = useState(pending);
    const [pathResult, setPathResult] = useState(null);
    const [pathPage, setPathPage] = useState(0);
    const graphRef = useRef(null);
    const version = useRef(0);
    const displayNetwork = useRef(empty);
    const change = (event) => setFilters({...filters, [event.target.name]: event.target.value});
    const activeFilters = useRef(blank);
    const task = async (action) => {
      setLoading(true);
      try { await action(); }
      catch (error) { setMessage(error.message); }
      finally { setLoading(false); }
    };

    async function load(options, after = "") {
      const ticket = ++version.current;
      const result = await read("view", {}, {...options, after});
      if (ticket !== version.current) return;
      activeFilters.current = options;
      setBase(result);
      setExtras({});
      setEdge(null);
      setSelected(null);
      setAnalysis(null);
      setPathResult(null);
      setPathPage(0);
      if (result.edges.length) {
        setMessage(result.edges.length + " proposed links in this view.");
      } else {
        const progress = await read("status");
        if (ticket !== version.current) return;
        setMessage(progress.pending ? "The graph index is updating. Refresh to check for links." :
          (result.nodes.length ? "No links meet the current filters. Select a case to inspect its evidence." :
            "No indexed cases are available with these filters."));
      }
    }

    async function getChoices(term = "") {
      const page = await read("cases", {}, {q: term});
      setChoices((old) => [...new Map([...old, ...page.items].map((item) => [item.id, item])).values()].slice(-100));
    }

    useEffect(() => {
      const refresh = () => task(() => Promise.all([load(activeFilters.current), getChoices()]));
      refresh();
      const useCase = (event) => {
        const item = {...event.detail, label: event.detail.title || event.detail.label};
        setChoices((old) => [item, ...old.filter((entry) => entry.id !== item.id)].slice(0, 100));
      };
      const panel = document.getElementById("relationship-panel");
      panel.addEventListener("xeye:graph-open", refresh);
      document.addEventListener("xeye:case", useCase);
      return () => {
        version.current += 1;
        panel.removeEventListener("xeye:graph-open", refresh);
        document.removeEventListener("xeye:case", useCase);
      };
    }, []);

    async function expand() {
      if (!selected || selected.kind !== "Case") return;
      await task(async () => {
        const existing = extras[selected.id];
        if (existing && !existing.next) {
          const updated = {...extras};
          delete updated[selected.id];
          setExtras(updated);
          return;
        }
        const result = await read("expand/" + encodeURIComponent(selected.id), {},
          {after: existing?.next || "", indicator: activeFilters.current.indicator});
        // A single active expansion bounds canvas size even across large investigations.
        setExtras({[selected.id]: result});
        setMessage(result.nodes.length - 1 + " evidence and observation nodes in this page.");
      });
    }

    async function chooseEdge(item) {
      if (item.kind === "possible_link") await task(async () => {
        setSelected(null);
        setEdge(await read("edge/" + item.id));
      });
      else if (item.kind === "candidate_cluster") {
        const supporting = canvas.edges.find((edge) => edge.kind === "possible_link" &&
          (edge.source === item.target || edge.target === item.target));
        if (supporting) await chooseEdge(supporting);
        else setMessage("Candidate campaign membership from the weighted Louvain community.");
      } else {
        const cited = canvas.nodes.find((node) => node.id === item.target);
        if (cited) chooseNode(cited);
      }
    }

    function chooseNode(item) {
      setEdge(null);
      setSelected(item);
    }

    const canvas = useMemo(() => {
      const mergedNodes = new Map();
      const mergedEdges = new Map();
      const offset = pathPage * 70;
      const pathWindow = pathResult && {nodes: pathResult.nodes.slice(offset, offset + 71),
        edges: pathResult.edges.slice(offset, offset + 70)};
      for (const section of [pathWindow || base, ...Object.values(extras)]) {
        section.nodes.forEach((node) => mergedNodes.set(node.id, node));
        section.edges.forEach((item) => mergedEdges.set(item.id, item));
      }
      if (analysis) {
        const campaigns = new Map(analysis.campaigns.map((item) => [item.id, item]));
        for (const id of [...mergedNodes.keys()]) {
          const cluster = analysis.assignments[id];
          if (cluster && campaigns.has(cluster)) {
            mergedNodes.set(cluster, campaigns.get(cluster));
            const membership = cluster + ":" + id;
            mergedEdges.set(membership, {id: membership, source: cluster, target: id, kind: "candidate_cluster", score: 100});
          }
        }
      }
      return {nodes: [...mergedNodes.values()], edges: [...mergedEdges.values()], labels: mergedNodes};
    }, [base, pathResult, pathPage, extras, analysis]);
    displayNetwork.current = canvas;

    const options = (initial) => [h("option", {value: "", key: ""}, initial),
      ...choices.map((item) => h("option", {key: item.id, value: item.id}, item.label))];
    const inputDate = (name) => h("input", {name, type: "date", value: filters[name], onChange: change});
    const graphSelected = selected && extras[selected.id];

    return h(React.Fragment, null,
      h("form", {className: "graph-filters", onSubmit: (event) => {
        event.preventDefault(); task(() => load(filters));
      }},
      h(Field, {label: "Case"}, h("select", {name: "focus", value: filters.focus, onChange: change}, options("All cases"))),
      h("button", {disabled: loading}, "Show relationships")),
      h("details", {className: "graph-advanced"}, h("summary", null, "Filters and graph tools"),
      h("form", {className: "graph-filters", onSubmit: (event) => {
        event.preventDefault(); task(() => load(filters));
      }},
      h(Field, {label: "Indicator"}, h("select", {name: "indicator", value: filters.indicator, onChange: change},
        h("option", {value: ""}, "All indicators"), ...Object.entries(display).map(([value, label]) => h("option", {key: value, value}, label)))),
      h(Field, {label: "Source"}, h("select", {name: "source", value: filters.source, onChange: change},
        h("option", {value: ""}, "All sources"), h("option", {value: "uploaded"}, "Uploaded cases"), h("option", {value: "public"}, "Public reports"))),
      h(Field, {label: "Minimum score"}, h("input", {name: "minimum", type: "number", min: 0, max: 100, required: true,
        value: filters.minimum, onChange: change})),
      h(Field, {label: "From"}, inputDate("start")), h(Field, {label: "Through"}, inputDate("end")),
      h("button", {disabled: loading}, "Apply")),
      h("form", {className: "inline", onSubmit: (event) => {
        event.preventDefault();
        const query = new FormData(event.currentTarget).get("term");
        task(() => getChoices(query));
      }},
      h(Field, {label: "Find a case"}, h("input", {name: "term", maxLength: 100, type: "search"})),
      h("button", null, "Find")),
      h("div", {className: "graph-actions"},
        h("button", {disabled: loading, onClick: () => task(async () => {
          setAnalysis(await read("analytics", {}, activeFilters.current));
          setMessage("Campaign candidates and indicator centrality calculated.");
        })}, "Find clusters"),
        h("button", {disabled: !base.next || loading, onClick: () => task(() => load(activeFilters.current, base.next))}, "Next links"),
        h("button", {disabled: !canvas.nodes.length || typeof cytoscape !== "function", onClick: () => fitGraph(graphRef.current)}, "Fit graph"),
        h("button", {disabled: !canvas.nodes.length || typeof cytoscape !== "function", onClick: () => {
          if (!graphRef.current) return;
          const blob = graphRef.current.png({output: "blob", bg: "#0c1825", scale: 2});
          file("xeye-relationships.png", blob);
        }}, "Export PNG"),
        h("button", {disabled: !canvas.nodes.length || loading, onClick: () => task(async () => {
          const {nodes, edges} = displayNetwork.current;
          const current = {nodes, edges};
          const ids = current.edges.filter((item) => item.kind === "possible_link").map((item) => item.id);
          const report = await read("export", {method: "POST", headers: {"Content-Type": "application/json"},
            body: JSON.stringify({links: ids})});
          if (report.items.length !== ids.length) {
            setMessage("Some links changed. Refresh before exporting.");
            return;
          }
          const payload = {...current, filters: activeFilters.current, explanations: report.items};
          file("xeye-relationships.json", new Blob([JSON.stringify(payload, null, 2)], {type: "application/json"}));
        })}, "Export JSON"))),
      h("p", {className: "graph-message", role: "status", "aria-live": "polite"},
        loading ? "Working…" : message),
      h("div", {className: "graph-access"},
        h("h3", null, "Cases"),
        h("div", {className: "graph-actions"}, canvas.nodes.filter((item) => item.kind === "Case").map((item) =>
          h("button", {key: item.id, onClick: () => chooseNode(item)}, item.label))),
        canvas.edges.filter((item) => item.kind === "possible_link").map((item) => h("div", {key: item.id},
          h("button", {onClick: () => chooseEdge(item)}, (canvas.labels.get(item.source)?.label || item.source) + " ↔ " +
            (canvas.labels.get(item.target)?.label || item.target) + " · " + item.score.toFixed(0))))),
      selected && h("section", {className: "graph-detail"},
        h("h3", null, selected.label),
        selected.origin && h("p", null, [selected.origin, (selected.date || "").slice(0, 10)].filter(Boolean).join(" · ")),
        selected.method && h("p", null, selected.classification + " · " + selected.method),
        selected.citation && h(Source, {item: {value: selected.kind, classification: selected.citation.classification || "FACT", citation: selected.citation}}),
        selected.kind === "Case" && h("div", {className: "graph-actions"},
          h("button", {disabled: loading, onClick: expand}, graphSelected ? graphSelected.next ? "Next evidence" : "Collapse evidence" : "Expand evidence"),
          graphSelected?.next && h("button", {onClick: () => setExtras({})}, "Collapse evidence"))),
      h(EdgeDetails, {edge, update: setEdge, message: setMessage}),
      canvas.nodes.length > 0 && h(Canvas, {graph: canvas, assignments: analysis?.assignments || emptyAssignments, graphRef, pickEdge: chooseEdge, pickNode: chooseNode}),
      h("details", {className: "graph-advanced"}, h("summary", null, "Find a path between cases"),
      h("form", {className: "graph-filters graph-path", onSubmit: (event) => {
        event.preventDefault();
        const form = Object.fromEntries(new FormData(event.currentTarget));
        task(async () => {
          const result = await read("path", {}, {...activeFilters.current, ...form, focus: ""});
          setExtras({}); setEdge(null); setSelected(null);
          setPathResult(result);
          setPathPage(0);
          setMessage(result.hops === null ? "No path meets these filters." : result.hops + " links · path strength " + result.strength.toFixed(1) + " / 100.");
        });
      }},
      h(Field, {label: "Start case"}, h("select", {name: "first", required: true}, options("Choose start"))),
      h(Field, {label: "End case"}, h("select", {name: "second", required: true}, options("Choose end"))),
      h(Field, {label: "Path"}, h("select", {name: "mode"}, h("option", {value: "strongest"}, "Strongest"), h("option", {value: "shortest"}, "Fewest links"))),
      h("button", {disabled: loading}, "Find path"),
      pathResult && pathResult.hops > 70 && h("button", {type: "button", disabled: pathPage === 0, onClick: () => setPathPage(pathPage - 1)}, "Previous path segment"),
      pathResult && pathResult.hops > 70 && h("button", {type: "button", disabled: (pathPage + 1) * 70 >= pathResult.hops,
        onClick: () => setPathPage(pathPage + 1)}, "Next path segment"),
      pathResult && h("button", {type: "button", onClick: () => setPathResult(null)}, "Clear path"))),
      h("div", {className: "graph-access"},
        analysis && h("details", null, h("summary", null, "Pivotal indicators"),
          h("ul", null, analysis.indicator_centrality.map((item) =>
            h("li", {key: item.subtype + item.label}, item.label + " · " + item.degree + " cases"))))));
  }

  const host = document.getElementById("relationship-root");
  const panel = document.getElementById("relationship-panel");
  let root = null;
  panel.addEventListener("xeye:graph-open", () => {
    if (state.token && !root) {
      root = ReactDOM.createRoot(host);
      root.render(h(RelationshipGraph));
    }
  });
  document.addEventListener("xeye:signed-out", () => {
    if (root) root.unmount();
    root = null;
  });
}());
