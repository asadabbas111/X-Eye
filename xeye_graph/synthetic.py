"""Create reproducible, evidence-cited planted links and harder control pairs."""

from __future__ import annotations

from datetime import date, timedelta

import numpy as np
import ppdeep

from .domain import Item, Profile, digest, link_id

SECTORS = ("manufacturing", "distribution", "telecommunications", "retail", "education", "hosting")
REGIONS = ("US", "GB", "DE", "JP", "CA", "AU")


def _sample(seed: int, group: int, side: int, scenario: int, rng: np.random.Generator) -> Profile:
    family = digest([seed, group])[:11]
    identity = f"s-{seed:x}-{group:06x}-{side:x}"
    label = f"Synthetic {SECTORS[group % len(SECTORS)]} investigation {group + 1}/{side + 1}"
    timestamp = (date(2023, 1, 1) + timedelta(days=group % 900 + 2 * side)).isoformat()
    raw = f"{label} {timestamp} {family}"
    pointer = {"evidence_id": "receipt-" + identity, "filename": identity + ".txt", "sha256": digest(raw),
               "location": {"line": 1}, "method": "synthetic.v1"}
    def make(kind: str, value: str) -> Item:
        return Item(kind, value, {**pointer, "location": {"field": kind}})

    xs = [make("evidence", pointer["filename"]), make("time", timestamp),
          make("geo", REGIONS[group % len(REGIONS)]), make("ip", "8.8.8.8"),
          make("domain", f"per-host-{family}{side}.example.org"),
          make("ttp", f"T{1001 + group % 95}"), make("hash", digest([identity, 0]))]
    if scenario in (0, 1, 2, 6):
        xs.append(make("domain", "relay-" + family + ".net"))
    if scenario in (0, 1, 5, 6):
        xs.append(make("hash", digest([family, "shared-sample"])))
    if scenario in (0, 4):
        xs.append(make("username", "alias_" + family[:-1] + ("1" if side else "l")))
    if scenario in (2, 5):
        xs.append(make("domain", "relay-" + family[:-1] + ("0" if side else "o") + ".org"))
    if scenario in (1, 4):
        xs.append(make("topic", "synthetic" + family))
    if scenario == 3:
        base = bytearray(np.random.default_rng(seed + group).bytes(5600))
        base[50:90] = np.random.default_rng(side).bytes(40)
        xs.append(make("ssdeep", ppdeep.hash(bytes(base))))
    if scenario == 7:
        xs = [item for item in xs if item.kind not in {"geo", "time", "ttp"}]
        xs.append(make("ip", "1.1.1.1"))
    family_text = " Synthetic" + family + " ransomware." if scenario in (1, 4) else ""
    narrator = make("narrative", raw + ". An examiner found a reportable connection during sequence review." + family_text)
    vector_seed = group if scenario != 7 else max(0, group - group % 3)
    center = np.random.default_rng(seed + 1000 + vector_seed).standard_normal(384)
    noise = (.23 if scenario in (0, 1, 2, 3, 4, 5) else .80)
    embedding = center + rng.standard_normal(384) * noise
    embedding = embedding / np.linalg.norm(embedding)
    return Profile(identity, label, "synthetic", timestamp, xs, [narrator], embedding.tolist(), "synthetic-fixture-v1")


def network(node_target: int, seed: int = 451) -> tuple[list[Profile], set[str]]:
    """Create at least the requested number of typed graph nodes with exhaustive truth."""
    rng = np.random.default_rng(seed)
    profiles, links, nodes, index = [], set(), 0, 0
    while nodes < node_target or index < 4:
        pair = [_sample(seed, index, side, index % 7, rng) for side in (0, 1)]
        profiles.extend(pair)
        links.add(link_id(pair[0].id, pair[1].id))
        batch = pair
        if index % 6 == 0:
            control = _sample(seed, 200_000 + index, 0, 7, rng)
            profiles.append(control)
            batch = [*pair, control]
        nodes += sum(1 + sum(item.kind not in {"time", "narrative"} for item in profile.items) for profile in batch)
        index += 1
    return profiles, links


def training_pairs(seed: int, groups: int) -> list[tuple[str, int, Profile, Profile]]:
    """Use distinct campaign groups across splits and include correlated negative controls."""
    rng = np.random.default_rng(seed)
    rows = []
    samples = []
    for index in range(groups):
        scenario = index % 8
        pair = [_sample(seed, index, side, scenario, rng) for side in (0, 1)]
        rows.append((f"synthetic:{seed}:{index}", 1, *pair))
        samples.append(pair)
    for index in range(groups):
        target = (index + 3 + int(rng.integers(0, max(1, groups - 4)))) % groups
        left, right = samples[index][0], samples[target][1]
        rows.append((f"synthetic:{seed}:{index}:{target}", 0, left, right))
        if index % 3 == 0:
            # A distinct case sharing a sector technique and date/place creates a harder negative.
            control = _sample(seed, groups + index, 1, 7, rng)
            pointer = control.items[0].citation
            control.items.extend(Item(item.kind, item.value, {**pointer, "location": {"field": item.kind}})
                                 for item in left.items if item.kind in {"time", "geo", "ttp"})
            if index % 2 == 0:
                control.vector = left.vector
            rows.append((f"synthetic:{seed}:decoy:{index}", 0, left, control))
    return rows
