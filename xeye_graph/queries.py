"""Scoped graph paging, evidence drilldown and NetworkX analytics."""

from __future__ import annotations

import json
import math
import os
from dataclasses import dataclass
from itertools import islice
from pathlib import Path

import networkx as nx

from xeye.store import canonical

from .db import GraphDB
from .domain import digest
from .signals import RULE_PATH, Rules

GRAPH_RULES = Path(os.getenv("XEYE_CORRELATION_RULES", RULE_PATH))


@dataclass(frozen=True)
class Filters:
    """One reproducible view shared by rendering, export and analytics."""

    source: str = ""
    indicator: str = ""
    start: str = ""
    end: str = ""
    minimum: float = 55.
    focus: str = ""


class GraphView:
    """Run each read against an induced subgraph of currently authorized cases."""

    def __init__(self, graph: GraphDB, private_ids: set[str] | None) -> None:
        self.graph = graph
        self.private_ids = private_ids

    def _scope(self, db, filters: Filters) -> tuple[str, list]:
        phrases = ["archived=0"]
        arguments: list = []
        if self.private_ids is not None:
            phrases.append(f"(origin='public' OR id IN ({db.set_query()}))")
            arguments.append(canonical(sorted(self.private_ids)))
        for field, operator, value in (("origin", "=", filters.source), ("occurred", ">=", filters.start),
                                       ("occurred", "<=", filters.end + "T23:59:59.999999+00:00" if filters.end else "")):
            if value:
                phrases.append(f"{field}{operator}?")
                arguments.append(value)
        return "WITH allowed AS (SELECT id,label,origin,occurred FROM graph_profiles WHERE " + " AND ".join(phrases) + ") ", arguments

    def _edge_scope(self, db, filters: Filters) -> tuple[str, list]:
        prefix, args = self._scope(db, filters)
        query = """ FROM graph_links l
                     JOIN allowed a ON a.id=l.a JOIN allowed b ON b.id=l.b WHERE l.score>=?"""
        args.append(filters.minimum)
        if filters.indicator:
            query += " AND EXISTS(SELECT 1 FROM graph_link_types t WHERE t.id=l.id AND t.subtype=?)"
            args.append(filters.indicator)
        if filters.focus:
            query += " AND (l.a=? OR l.b=?)"
            args.extend((filters.focus, filters.focus))
        return prefix + "SELECT l.id,l.a,l.b,l.score,a.label AS a_label,b.label AS b_label," \
               "a.origin AS a_origin,b.origin AS b_origin,a.occurred AS a_date,b.occurred AS b_date" + query, args

    @staticmethod
    def _case(identity: str, label: str, origin: str, occurred: str) -> dict:
        return {"id": identity, "label": label, "kind": "Case", "origin": origin, "date": occurred}

    @staticmethod
    def _edge(row) -> dict:
        return {"id": row["id"], "source": row["a"], "target": row["b"],
                "kind": "possible_link", "classification": "INFERENCE", "score": row["score"]}

    def page(self, filters: Filters, after: str = "", limit: int = 100) -> dict:
        """Keyset paginate visible links, keeping the canvas under a node budget."""
        with self.graph.connect() as db:
            sql, args = self._edge_scope(db, filters)
            rows = db.execute(sql + " AND l.id>? ORDER BY l.id LIMIT ?", (*args, after, limit + 1)).fetchall()
        nodes = {}
        for row in rows[:limit]:
            for side in ("a", "b"):
                nodes[row[side]] = self._case(row[side], row[side + "_label"], row[side + "_origin"], row[side + "_date"])
        if filters.focus and filters.focus not in nodes and not after:
            hit = self.case_choices("", "", 1, filters, forced=filters.focus)
            nodes.update((case["id"], case) for case in hit["items"])
        elif not nodes and not after and not filters.focus:
            cases = self.case_choices("", "", min(limit, 24), filters)
            nodes.update((case["id"], case) for case in cases["items"])
        return {"nodes": list(nodes.values()), "edges": [self._edge(row) for row in rows[:limit]],
                "next": rows[limit - 1]["id"] if len(rows) > limit else None}

    def case_choices(self, term: str, after: str, limit: int, filters: Filters = Filters(), forced: str = "") -> dict:
        """Search or paginate case nodes, including cases with insufficient links."""
        with self.graph.connect() as db:
            prefix, args = self._scope(db, filters)
            match = "POSITION(LOWER(?) IN LOWER(label))>0" if db.postgres else "instr(lower(label),lower(?))>0"
            sql = prefix + "SELECT * FROM allowed WHERE id>? " + ("AND " + match + " " if term else "")
            args.append(after)
            if term:
                args.append(term)
            if forced:
                sql += "AND id=? "
                args.append(forced)
            rows = db.execute(sql + "ORDER BY id LIMIT ?", (*args, limit + 1)).fetchall()
        return {"items": [self._case(row["id"], row["label"], row["origin"], row["occurred"]) for row in rows[:limit]],
                "next": rows[limit - 1]["id"] if len(rows) > limit else None}

    def edge(self, identity: str, actor: str) -> dict | None:
        """Disclose evidence, explanation and the investigator's own latest decision."""
        with self.graph.connect() as db:
            prefix, args = self._scope(db, Filters())
            row = db.execute(prefix + """SELECT l.* FROM graph_links l JOIN allowed a ON a.id=l.a
                         JOIN allowed b ON b.id=l.b WHERE l.id=?""", (*args, identity)).fetchone()
            if not row:
                return None
            vote = db.execute("""SELECT decision,digest,created_at FROM graph_reviews WHERE a=? AND b=?
                                 AND actor=? ORDER BY created_at DESC,id DESC LIMIT 1""",
                              (row["a"], row["b"], actor)).fetchone()
        fingerprint = digest(row["explanation"])
        return {**self._edge(row), **json.loads(row["explanation"]), "fingerprint": fingerprint,
                "review": {**dict(vote), "current": vote["digest"] == fingerprint} if vote else None}

    def export(self, identities: list[str]) -> list[dict]:
        """Export explanations for a bounded set of visible links."""
        with self.graph.connect() as db:
            prefix, args = self._scope(db, Filters())
            rows = db.execute(prefix + f"""SELECT l.* FROM graph_links l JOIN allowed a ON a.id=l.a
                JOIN allowed b ON b.id=l.b WHERE l.id IN ({db.set_query()}) ORDER BY l.id""",
                              (*args, canonical(sorted(set(identities))))).fetchall()
        return [{**self._edge(row), **json.loads(row["explanation"])} for row in rows]

    def expand(self, identity: str, after: str, limit: int, indicator: str) -> dict | None:
        """Page a case's cited evidence subgraph, including parents of visible leaves."""
        with self.graph.connect() as db:
            prefix, args = self._scope(db, Filters())
            case = db.execute(prefix + "SELECT * FROM allowed WHERE id=?", (*args, identity)).fetchone()
            if not case:
                return None
            rows = db.execute("""SELECT n.* FROM graph_nodes n WHERE n.case_id=? AND n.id>? AND n.kind<>'Case'
                               AND (?='' OR n.subtype=?) ORDER BY n.id LIMIT ?""",
                              (identity, after, indicator, indicator, limit + 1)).fetchall()
            leaves = [row["id"] for row in rows[:limit]]
            edges = db.execute(f"""SELECT * FROM graph_adjacency WHERE case_id=? AND dst IN ({db.set_query()})""",
                               (identity, canonical(leaves))).fetchall()
            parents = sorted({edge["src"] for edge in edges if edge["src"] != identity} - set(leaves))
            other = db.execute(f"SELECT * FROM graph_nodes WHERE case_id=? AND id IN ({db.set_query()})",
                               (identity, canonical(parents))).fetchall()
            parent_edges = db.execute(f"""SELECT * FROM graph_adjacency WHERE case_id=? AND src=?
                                          AND dst IN ({db.set_query()})""",
                                      (identity, identity, canonical(parents))).fetchall()
        nodes = [self._case(case["id"], case["label"], case["origin"], case["occurred"])]
        nodes.extend({"id": node["id"], "kind": node["kind"], "subtype": node["subtype"], "label": node["label"],
                      "citation": json.loads(node["citation"]) if node["citation"] else None, "owner": identity}
                     for node in [*rows[:limit], *other])
        return {"nodes": nodes, "edges": [
            {"id": digest((edge["src"], edge["dst"], edge["kind"]))[:32], "source": edge["src"],
             "target": edge["dst"], "kind": edge["kind"], "score": 100 * edge["weight"]}
            for edge in [*edges, *parent_edges]],
            "next": rows[limit - 1]["id"] if len(rows) > limit else None}

    def _network(self, filters: Filters) -> nx.Graph:
        with self.graph.connect() as db:
            scope, args = self._scope(db, filters)
            cases = db.execute(scope + "SELECT * FROM allowed ORDER BY id", args).fetchall()
            edge_scope, args = self._edge_scope(db, filters)
            edges = db.execute(edge_scope + " ORDER BY l.a,l.b", args).fetchall()
        graph = nx.Graph()
        for row in cases:
            graph.add_node(row["id"], view=self._case(row["id"], row["label"], row["origin"], row["occurred"]))
        for row in edges:
            graph.add_edge(row["a"], row["b"], weight=row["score"] / 100, value=self._edge(row),
                           cost=-math.log(min(1., max(.000001, row["score"] / 100))))
        return graph

    def analyze(self, filters: Filters) -> dict:
        """Detect weighted Louvain communities and rank indicator degree centrality."""
        graph = self._network(filters)
        communities = nx.community.louvain_communities(graph, weight="weight", seed=451) if graph.number_of_edges() else []
        assignments = {}
        campaigns = []
        for group in sorted(communities, key=lambda values: sorted(values)[0]):
            if len(group) < 2:
                continue
            members = sorted(group)
            identity = "campaign:" + digest(members)[:20]
            campaigns.append({"id": identity, "kind": "Campaign", "label": f"Candidate campaign · {len(group)} cases",
                              "member_count": len(group), "classification": "INFERENCE",
                              "method": "weighted Louvain, seed 451"})
            assignments.update((member, identity) for member in members)
        with self.graph.connect() as db:
            scope, args = self._scope(db, filters)
            degrees = db.execute(scope + """SELECT n.subtype,n.label,COUNT(*) AS degree
                       FROM graph_nodes n JOIN allowed a ON a.id=n.case_id WHERE n.kind='Indicator'
                       AND (?='' OR n.subtype=?) GROUP BY n.subtype,n.label HAVING COUNT(*)>1
                       ORDER BY degree DESC,n.subtype,n.label""",
                                 (*args, filters.indicator, filters.indicator))
            rules = Rules(GRAPH_RULES)
            degrees = list(islice((row for row in degrees if not rules.common(row["subtype"], row["label"])), 20))
        denominator = max(1, graph.number_of_nodes())
        return {"assignments": assignments, "campaigns": campaigns,
                "indicator_centrality": [{**dict(row), "centrality": row["degree"] / denominator} for row in degrees],
                "case_count": graph.number_of_nodes(), "link_count": graph.number_of_edges()}

    def path(self, start: str, end: str, filters: Filters, mode: str) -> dict | None:
        """Find fewest hops or maximize score product over an authorized subgraph."""
        graph = self._network(filters)
        if start not in graph or end not in graph:
            return None
        try:
            chain = nx.shortest_path(graph, start, end, weight="cost" if mode == "strongest" else None)
        except nx.NetworkXNoPath:
            return {"nodes": [], "edges": [], "mode": mode, "hops": None, "strength": None}
        links = [graph[a][b]["value"] for a, b in zip(chain, chain[1:])]
        return {"nodes": [graph.nodes[node]["view"] for node in chain], "edges": links, "mode": mode,
                "hops": len(links), "strength": round(100 * math.prod(edge["score"] / 100 for edge in links), 5)}
