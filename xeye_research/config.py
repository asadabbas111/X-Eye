"""Reviewed public source registry and runtime configuration."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit

REVIEWED = "2026-12-15"
WIKI_TOPICS = (
    (("wannacry", "wannacrypt"), "WannaCry_ransomware_attack", "Q29908721"),
    (("solarwinds", "sunburst"), "2020_United_States_federal_government_data_breach", "Q104236216"),
    (("colonial pipeline", "darkside"), "Colonial_Pipeline_ransomware_attack", "Q106768030"),
    (("notpetya", "petya"), "2017_Ukraine_ransomware_attacks", "Q30898126"),
    (("moveit",), "MOVEit", "Q28445936"),
    (("lockbit",), "LockBit", "Q113571236"),
    (("cl0p", "clop"), "Clop_(hacker_group)", "Q120405999"),
    (("sandworm",), "Sandworm_(hacker_group)", "Q100605916"),
    (("volt typhoon",), "Volt_Typhoon", "Q118773279"),
)
CREDIBILITY = {"official": 1.0, "vendor": .90, "news": .82, "unverified": .75}
CISA_CASE_PATHS = tuple("/news-events/cybersecurity-advisories/" + code for code in (
    "aa23-158a", "aa23-075a", "aa20-352a", "aa21-131a", "ta17-132a", "ta17-181a",
))
DOJ_CASE_PATHS = (
    "/archives/opa/pr/us-and-uk-disrupt-lockbit-ransomware-variant",
    "/archives/opa/pr/six-russian-gru-officers-charged-connection-worldwide-deployment-destructive-malware-and",
    "/archives/opa/pr/us-government-disrupts-botnet-peoples-republic-china-used-conceal-hacking-critical",
    "/archives/opa/pr/court-authorized-operation-disrupts-worldwide-botnet-used-peoples-republic-china-state",
)


@dataclass(frozen=True)
class Source:
    """A specific public endpoint and its reviewed reuse limits."""

    name: str
    label: str
    mode: str
    tier: str
    license: str
    terms: str
    url: str
    landing_hosts: tuple[str, ...]
    retention: str = "excerpt"
    portability: bool = True
    requires_contact: bool = False
    min_seconds: float = 2
    max_bytes: int = 6 * 1024 * 1024

    @property
    def host(self) -> str:
        """Collection origin fixed by the source registry."""
        return urlsplit(self.url).netloc

    def public_policy(self) -> dict:
        """Expose the policy and the requirement to check live robots."""
        return {"source": self.name, "label": self.label, "source_type": self.mode,
                "credibility": self.tier, "license": self.license, "terms_url": self.terms,
                "reviewed_at": REVIEWED, "endpoint": self.url, "retention": self.retention,
                "portable": self.portability, "robots_policy": "checked before HTTP collection",
                "contact_required": self.requires_contact}


SOURCES = (
    Source("mitre", "MITRE ATT&CK", "stix", "official", "MITRE ATT&CK license",
           "https://github.com/mitre-attack/attack-stix-data/blob/master/LICENSE.txt",
           "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack.json",
           ("attack.mitre.org",), max_bytes=72 * 1024 * 1024),
    Source("kev", "CISA KEV", "catalog", "official", "CC0 1.0",
           "https://github.com/cisagov/kev-data/blob/develop/LICENSE",
           "https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json",
           ("www.cisa.gov",)),
    Source("nvd", "NIST NVD", "bulk", "official", "NVD public domain; NIST attribution",
           "https://nvd.nist.gov/General/FAQ-Sections/General-FAQs",
           "https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-recent.meta", ("nvd.nist.gov",),
           min_seconds=3, max_bytes=18 * 1024 * 1024),
    Source("cisa_rss", "CISA advisories", "rss", "official", "Agency feed metadata",
           "https://www.cisa.gov/news-events/cybersecurity-advisories",
           "https://www.cisa.gov/cybersecurity-advisories/all.xml", ("www.cisa.gov", "cisa.gov"),
           retention="metadata"),
    Source("cisa_cases", "CISA public case advisories", "reports", "official", "Agency-authored public advisory excerpts",
           "https://www.cisa.gov/news-events/cybersecurity-advisories",
           "https://www.cisa.gov" + CISA_CASE_PATHS[0], ("www.cisa.gov", "cisa.gov")),
    Source("ncsc", "UK NCSC", "rss", "official", "Open Government Licence v3.0",
           "https://www.ncsc.gov.uk/section/about-this-website/terms-and-conditions",
           "https://www.ncsc.gov.uk/api/1/services/v1/all-rss-feed.xml", ("www.ncsc.gov.uk", "ncsc.gov.uk"),
           retention="metadata"),
    Source("cert_eu", "CERT-EU", "rss", "official", "CC BY 4.0 where applicable",
           "https://cert.europa.eu/legal-notice",
           "https://cert.europa.eu/publications/security-advisories-rss", ("cert.europa.eu",), retention="metadata"),
    Source("doj", "U.S. Department of Justice", "rss", "official", "US government public-domain text where indicated",
           "https://www.justice.gov/legalpolicies",
           "https://www.justice.gov/news/rss?type=press_release&m=1", ("www.justice.gov", "justice.gov"),
           retention="metadata"),
    Source("doj_cases", "U.S. Department of Justice public case releases", "reports", "official",
           "US government public-domain text where indicated", "https://www.justice.gov/legalpolicies",
           "https://www.justice.gov" + DOJ_CASE_PATHS[0], ("www.justice.gov", "justice.gov")),
    Source("fbi", "Federal Bureau of Investigation", "rss", "official", "FBI public information policy",
           "https://www.fbi.gov/privacy-policy",
           "https://www.fbi.gov/feeds/national-press-releases/rss.xml", ("www.fbi.gov", "fbi.gov"),
           retention="metadata"),
    Source("cisco", "Cisco Systems, Inc.", "rss", "vendor", "Cisco syndicated metadata, non-commercial",
           "https://sec.cloudapps.cisco.com/security/center/rss.x",
           "https://sec.cloudapps.cisco.com/security/center/psirtrss20/CiscoSecurityAdvisory.xml",
           ("sec.cloudapps.cisco.com", "www.cisco.com", "tools.cisco.com"),
           retention="metadata", portability=False),
    Source("eff", "Electronic Frontier Foundation", "rss", "news", "EFF feed metadata; site CC BY unless stated",
           "https://www.eff.org/copyright",
           "https://www.eff.org/rss/updates.xml", ("www.eff.org", "eff.org"), retention="metadata"),
    Source("misp", "MISP Galaxy", "repository", "unverified", "CC0 1.0 option",
           "https://github.com/MISP/misp-galaxy#license",
           "https://raw.githubusercontent.com/MISP/misp-galaxy/main/clusters/threat-actor.json",
           ("github.com", "www.misp-galaxy.org"), max_bytes=8 * 1024 * 1024),
    Source("wikipedia", "Wikipedia contributors", "wiki", "unverified", "CC BY-SA 4.0",
           "https://www.mediawiki.org/wiki/Wikimedia_APIs/Access_policy",
           "https://en.wikipedia.org/wiki/WannaCry_ransomware_attack", ("en.wikipedia.org",), requires_contact=True, min_seconds=3),
    Source("wikidata", "Wikidata contributors", "entity", "unverified", "CC0 1.0",
           "https://www.wikidata.org/wiki/Wikidata:Licensing",
           "https://www.wikidata.org/wiki/Q29908721", ("www.wikidata.org",), requires_contact=True, min_seconds=3),
)
REGISTRY = {source.name: source for source in SOURCES}


@dataclass(frozen=True)
class Config:
    """A standalone public research directory and bounded collector settings."""

    root: Path
    contact: str = ""
    noncommercial: bool = False
    min_refresh_seconds: int = 3600
    max_docs: int = 4500

    @classmethod
    def env(cls, root: Path | None = None) -> Config:
        value = os.getenv("XEYE_RESEARCH_CONTACT", "").strip()
        if any(char in value for char in "\r\n()") or len(value) > 180:
            raise ValueError("Invalid collector contact.")
        return cls(root or Path(os.getenv("XEYE_PUBLIC_DIR", "xeye-public")).resolve(), value,
                   os.getenv("XEYE_NONCOMMERCIAL_FEEDS", "") == "1")

    @property
    def user_agent(self) -> str:
        detail = f" ({self.contact})" if self.contact else ""
        return f"X-Eye-Research/4.0{detail}"

    @property
    def snapshots(self) -> Path:
        return self.root / "snapshots"
