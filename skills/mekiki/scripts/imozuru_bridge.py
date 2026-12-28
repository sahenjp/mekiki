"""Exchange research leads as JSON without making requests or executing tools."""
import argparse
import json
import re
import sys
from urllib.parse import unquote, urlsplit

SLUG = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9-]{0,38}/[a-zA-Z0-9_.-]{1,100}")
ARXIV = re.compile(r"(?:\d{4}\.\d{4,5}|[a-z-]+(?:\.[A-Z]{2})?/\d{7})(?:v\d+)?")
DOI = re.compile(r"10\.\d{4,9}/[-._;()/:a-zA-Z0-9]+")
NCT = re.compile(r"NCT\d{8}")
CVE = re.compile(r"CVE-\d{4}-\d{4,}")
GHSA = re.compile(r"GHSA(?:-[0-9A-Za-z]{4}){3}")
OSV = re.compile(r"[A-Za-z][A-Za-z0-9]*(?:-[A-Za-z0-9]+){1,8}")
RESERVED = {"orgs", "users", "settings", "features", "marketplace", "topics",
            "search", "collections", "apps", "login", "sponsors", "explore", "about"}
HF_RESERVED = {"datasets", "spaces", "papers", "docs", "blog", "models", "organizations",
               "join", "login", "pricing", "tasks", "settings", "search", "new"}
ARXIV_HOSTS = ("arxiv.org", "www.arxiv.org")
HF_HOSTS = ("huggingface.co", "www.huggingface.co")
TRIAL_HOSTS = ("clinicaltrials.gov", "www.clinicaltrials.gov", "classic.clinicaltrials.gov")
ADVISORY_HOSTS = ("nvd.nist.gov", "cve.org", "www.cve.org", "cve.mitre.org",
                  "osv.dev", "www.osv.dev")
BASE_KEYS = ("repos", "arxiv_ids", "dois")
EXTENDED_KEYS = BASE_KEYS + ("nct_ids", "cve_ids", "ghsa_ids", "hf_models", "hf_datasets")
REF_SOURCES = (("arxiv_ids", ARXIV, "https://arxiv.org/abs/"),
               ("dois", DOI, "https://doi.org/"),
               ("nct_ids", NCT, "https://clinicaltrials.gov/study/"),
               ("cve_ids", CVE, "https://www.cve.org/CVERecord?id="),
               ("ghsa_ids", GHSA, "https://github.com/advisories/"))


def public_parts(url):
    if not isinstance(url, str) or re.search(r"[\s\\\x00-\x1f]", url):
        return None
    try:
        p = urlsplit(url)
        if p.scheme in ("https", "http") and p.hostname and p.netloc.lower() == p.hostname:
            return p
    except ValueError:
        pass
    return None


def repo(slug):
    if not isinstance(slug, str) or not SLUG.fullmatch(slug):
        return None
    owner, name = slug.split("/")
    name = name.removesuffix(".git")
    if owner.lower() not in RESERVED and name.strip("."):
        return owner + "/" + name
    return None


def hf_slug(path):
    owner, _, name = path.partition("/")
    if not name or owner.lower() in HF_RESERVED:
        return None
    slug = owner + "/" + name.removesuffix(".git")
    if SLUG.fullmatch(slug) and slug.split("/")[1].strip("."):
        return slug
    return None


def save_advisories(text, save):
    for token in re.split(r"[^A-Za-z0-9-]+", text):
        if CVE.fullmatch(token):
            save("cve_ids", token)
        elif GHSA.fullmatch(token):
            save("ghsa_ids", token)


def export(data, query, round_number):
    if not isinstance(data, dict):
        raise ValueError("expected a mekiki JSON object")
    query = query or data.get("query") or data.get("target") or data.get("id")
    if not isinstance(query, str) or not query.strip():
        raise ValueError("provide --query for results without a query")
    hits = {}
    def emit(title, url):
        if public_parts(url):
            hits.setdefault(url, {"title": str(title or url), "url": url})
        elif url:
            raise ValueError("invalid result URL")
    def github(slug):
        slug = repo(slug)
        if not slug:
            raise ValueError("invalid repository")
        emit(slug, "https://github.com/" + slug)
    def refs(values):
        if not isinstance(values, dict):
            return
        for slug in values.get("github_slugs", []):
            github(slug)
        pmids = values.get("pmids", [])
        if not isinstance(pmids, list):
            raise ValueError("invalid pmids")
        for pmid in pmids:
            if not isinstance(pmid, str) or not re.fullmatch(r"[0-9]{1,9}", pmid):
                raise ValueError("invalid pmid")
            emit(pmid, f"https://pubmed.ncbi.nlm.nih.gov/{pmid}/")
        for key, pattern, prefix in REF_SOURCES:
            for value in values.get(key, []):
                if not isinstance(value, str) or not pattern.fullmatch(value):
                    raise ValueError("invalid " + key)
                emit(value, prefix + value)
    def paper(entry):
        if not isinstance(entry, dict):
            return
        title = entry.get("title")
        doi = entry.get("doi")
        if isinstance(doi, str) and DOI.fullmatch(doi):
            emit(title or doi, "https://doi.org/" + doi)
            return
        arxiv_id = entry.get("arxiv_id")
        if isinstance(arxiv_id, str) and ARXIV.fullmatch(arxiv_id):
            emit(title or arxiv_id, "https://arxiv.org/abs/" + arxiv_id)
            return
        if public_parts(entry.get("url")):
            emit(title, entry["url"])
    def trial(entry):
        if not isinstance(entry, dict):
            return
        nct_id = entry.get("nct_id")
        if isinstance(nct_id, str) and NCT.fullmatch(nct_id):
            emit(entry.get("title") or nct_id, "https://clinicaltrials.gov/study/" + nct_id)
    def forensics(entry):
        report = entry.get("forensics")
        if isinstance(report, dict):
            refs(report.get("extracted_refs"))
    if "candidates" in data:
        for candidate in data["candidates"]:
            github(candidate["summary"]["slug"])
        for hit in data.get("web_hits", []) + data.get("hn_mentions", []):
            emit(hit.get("title"), hit.get("url"))
    elif "issues" in data and "slug" in data:
        github(data["slug"])
        for issue in data["issues"]:
            emit(issue.get("title"), issue.get("url"))
    elif "papers" in data:
        for entry in data["papers"]:
            paper(entry)
        for hit in data.get("web_hits", []):
            emit(hit.get("title"), hit.get("url"))
    elif "paper" in data or "clinical_trials" in data:
        paper(data.get("paper"))
        for entry in data.get("clinical_trials", []):
            trial(entry)
        forensics(data)
    elif "artifact" in data or "artifacts" in data:
        artifacts = data.get("artifacts", [data.get("artifact")])
        if not isinstance(artifacts, list):
            raise ValueError("invalid artifacts")
        for info in artifacts:
            if info is None and "artifacts" not in data:
                continue
            if not isinstance(info, dict):
                raise ValueError("invalid artifact")
            slug = hf_slug(str(info.get("id") or ""))
            if slug:
                section = "datasets" if str(info.get("kind", data.get("kind", ""))).lower() == "dataset" else ""
                emit(slug, "https://huggingface.co/" + (section + "/" if section else "") + slug)
        for entry in data.get("linked_papers", []):
            paper(entry)
    elif "advisory" in data:
        info = data["advisory"] if isinstance(data["advisory"], dict) else {}
        identifier = data.get("id") or info.get("id")
        for url in info.get("references", []):
            if public_parts(url):
                emit(url, url)
        if isinstance(identifier, str) and OSV.fullmatch(identifier):
            emit(identifier, "https://osv.dev/vulnerability/" + identifier)
    elif "document" in data:
        document = data["document"]
        if isinstance(document, dict) and public_parts(document.get("url")):
            emit(document.get("title"), document["url"])
        forensics(data)
    elif "extracted_refs" in data:
        refs(data["extracted_refs"])
    else:
        raise ValueError("expected discover, inspect, papers, paper, model, advisory, url or extracted_refs")
    for warning in data.get("warnings", []):
        print("mekiki warning:", json.dumps(warning), file=sys.stderr)
    return {"round": round_number, "by": "mekiki", "method": "mekiki",
            "query": query, "hits": list(hits.values())}


def trim_link(url):
    extra = url.count(")") - url.count("(")
    end = len(url)
    while end:
        if url[end - 1] == ")" and extra > 0:
            extra -= 1
        elif url[end - 1] not in ".,;。]":
            break
        end -= 1
    return url[:end]


def scan(lines, text=False):
    result = {key: [] for key in EXTENDED_KEYS}
    seen = set()
    def save(key, value):
        if value and (key, value.lower()) not in seen:
            seen.add((key, value.lower()))
            result[key].append(value)
    for line in lines:
        if not line.strip():
            continue
        if text:
            links = re.findall(r"""https?://[^\s<>"']+""", line)
            row = {"hits": [{"url": trim_link(u)} for u in links]}
        else:
            row = json.loads(line)
        hits = row.get("hits", [row] if "url" in row else None)
        if not isinstance(hits, list):
            raise ValueError("expected imozuru query or fetch record")
        for hit in hits:
            aliases = hit.get("also", [])
            if not isinstance(aliases, list):
                raise ValueError("invalid URL aliases")
            for url in [hit["url"], *aliases]:
                p = public_parts(url)
                if not p:
                    continue
                path = p.path.lstrip("/")
                host = p.hostname
                if host in ("github.com", "www.github.com"):
                    if path.startswith("advisories/"):
                        save_advisories(path, save)
                    else:
                        save("repos", repo("/".join(path.split("/")[:2])))
                    continue
                if host in ARXIV_HOSTS or host in HF_HOSTS:
                    hugging = host in HF_HOSTS
                    section, _, value = path.partition("/")
                    value = value.removesuffix(".pdf")
                    allowed = ("papers",) if hugging else ("abs", "pdf", "html")
                    if section in allowed and ARXIV.fullmatch(value):
                        save("arxiv_ids", value)
                    elif hugging and section == "datasets":
                        save("hf_datasets", hf_slug(path.partition("/")[2]))
                    elif hugging:
                        save("hf_models", hf_slug(path))
                    continue
                if host in ("doi.org", "dx.doi.org") and DOI.fullmatch(path):
                    save("dois", path)
                    continue
                if host in TRIAL_HOSTS:
                    for segment in path.split("/"):
                        if NCT.fullmatch(segment):
                            save("nct_ids", segment)
                    continue
                if host in ADVISORY_HOSTS:
                    save_advisories(path + " " + unquote(p.query), save)
    return result


def collect(lines, text=False):
    found = scan(lines, text)
    return {key: found[key] for key in BASE_KEYS}


def collect_extended(lines, text=False):
    return scan(lines, text)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="action", required=True)
    send = commands.add_parser("export")
    send.add_argument("--query")
    send.add_argument("--round", type=int, required=True)
    read = commands.add_parser("collect")
    read.add_argument("--text", action="store_true")
    read.add_argument("--extended", action="store_true")
    args = parser.parse_args()
    try:
        if args.action == "export":
            if args.round < 0:
                raise ValueError("negative round")
            data = export(json.load(sys.stdin), args.query, args.round)
        elif args.extended:
            data = collect_extended(sys.stdin, args.text)
        else:
            data = collect(sys.stdin, args.text)
    except (ValueError, TypeError, KeyError, AttributeError, RecursionError) as exc:
        parser.error(str(exc))
    print(json.dumps(data, ensure_ascii=False))


if __name__ == "__main__":
    main()
