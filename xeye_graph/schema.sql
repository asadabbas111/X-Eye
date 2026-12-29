-- Graph schema v1. The SQL surface is shared by local Postgres and the embedded demo.
CREATE TABLE IF NOT EXISTS graph_profiles (
    id TEXT PRIMARY KEY, label TEXT NOT NULL, origin TEXT NOT NULL,
    occurred TEXT NOT NULL, archived INTEGER NOT NULL, payload TEXT NOT NULL,
    digest TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS graph_profiles_filter ON graph_profiles(origin,archived,occurred,id);

CREATE TABLE IF NOT EXISTS graph_nodes (
    case_id TEXT NOT NULL REFERENCES graph_profiles(id) ON DELETE CASCADE,
    id TEXT NOT NULL, kind TEXT NOT NULL, subtype TEXT NOT NULL,
    label TEXT NOT NULL, citation TEXT, PRIMARY KEY(case_id,id)
);
CREATE INDEX IF NOT EXISTS graph_node_types ON graph_nodes(case_id,kind,subtype,id);
CREATE TABLE IF NOT EXISTS graph_adjacency (
    case_id TEXT NOT NULL, src TEXT NOT NULL, dst TEXT NOT NULL,
    kind TEXT NOT NULL, weight DOUBLE PRECISION NOT NULL,
    PRIMARY KEY(case_id,src,dst,kind),
    FOREIGN KEY(case_id,src) REFERENCES graph_nodes(case_id,id) ON DELETE CASCADE,
    FOREIGN KEY(case_id,dst) REFERENCES graph_nodes(case_id,id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS graph_adjacency_reverse ON graph_adjacency(case_id,dst,src);

CREATE TABLE IF NOT EXISTS graph_postings (
    token TEXT NOT NULL, case_id TEXT NOT NULL REFERENCES graph_profiles(id) ON DELETE CASCADE,
    PRIMARY KEY(token,case_id)
);
CREATE INDEX IF NOT EXISTS graph_postings_case ON graph_postings(case_id,token);

CREATE TABLE IF NOT EXISTS graph_links (
    a TEXT NOT NULL REFERENCES graph_profiles(id), b TEXT NOT NULL REFERENCES graph_profiles(id),
    id TEXT NOT NULL UNIQUE, score DOUBLE PRECISION NOT NULL, baseline DOUBLE PRECISION NOT NULL,
    explanation TEXT NOT NULL, updated_at TEXT NOT NULL, CHECK(a<b), PRIMARY KEY(a,b)
);
CREATE INDEX IF NOT EXISTS graph_links_a_score ON graph_links(a,score,id);
CREATE INDEX IF NOT EXISTS graph_links_b_score ON graph_links(b,score,id);
CREATE INDEX IF NOT EXISTS graph_links_score ON graph_links(score,id);
CREATE TABLE IF NOT EXISTS graph_link_types (
    id TEXT NOT NULL REFERENCES graph_links(id) ON DELETE CASCADE, subtype TEXT NOT NULL,
    PRIMARY KEY(id,subtype)
);
CREATE INDEX IF NOT EXISTS graph_link_types_filter ON graph_link_types(subtype,id);

CREATE TABLE IF NOT EXISTS graph_reviews (
    id TEXT PRIMARY KEY, a TEXT NOT NULL, b TEXT NOT NULL, actor TEXT NOT NULL,
    decision TEXT NOT NULL CHECK(decision IN ('confirm','reject')),
    reference TEXT NOT NULL, features TEXT NOT NULL, digest TEXT NOT NULL, created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS graph_review_pair ON graph_reviews(a,b,actor,created_at,id);
CREATE TABLE IF NOT EXISTS graph_meta(key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS graph_fuzzy_cache (
    sha256 TEXT PRIMARY KEY, signature TEXT NOT NULL
);
