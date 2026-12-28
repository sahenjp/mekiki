import json
import pathlib
import subprocess
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "skills/mekiki/scripts/imozuru_bridge.py"
sys.path.insert(0, str(SCRIPT.parent))
import imozuru_bridge as bridge


class ExchangeTests(unittest.TestCase):
    def test_discovery(self):
        data = {"query": "attention", "candidates": [{"summary": {"slug": "org/model"}}],
                "web_hits": [{"url": "https://github.com/org/model", "title": "duplicate"}],
                "hn_mentions": [{"url": None}]}
        record = bridge.export(data, None, 2)
        self.assertEqual(len(record["hits"]), 1)
        self.assertEqual(record["round"], 2)
        self.assertEqual(bridge.collect([json.dumps(record)])["repos"], ["org/model"])

    def test_sources(self):
        data = {"extracted_refs": {"github_slugs": ["org/model"], "arxiv_ids": ["2101.03961"],
                                  "dois": ["10.1234/xyz"]}}
        row = bridge.export(data, "masking", 3)
        self.assertEqual(bridge.collect([json.dumps(row)]),
                         {"repos": ["org/model"], "arxiv_ids": ["2101.03961"], "dois": ["10.1234/xyz"]})

    def test_inspect(self):
        data = {"slug": "org/model", "issues": [{"title": "bug", "url": "https://github.com/org/model/issues/5"}]}
        self.assertEqual(len(bridge.export(data, "bug", 1)["hits"]), 2)

    def test_fetch_and_alias(self):
        lines = ['{"url":"https://arxiv.org/pdf/2101.03961v2.pdf"}',
                 '{"hits":[{"url":"https://github.com/Org/Model.git","also":["https://github.com/org/model/pull/2"]}]}']
        self.assertEqual(bridge.collect(lines), {"arxiv_ids": ["2101.03961v2"], "repos": ["Org/Model"], "dois": []})

    def test_text(self):
        hits = bridge.collect(["[src](https://github.com/org/model) https://doi.org/10.1234/a."], True)
        self.assertEqual(hits["repos"], ["org/model"])
        self.assertEqual(hits["dois"], ["10.1234/a"])

    def test_unsafe(self):
        for url in ["https://github.com.evil.org/o/r", "https://u@github.com/o/r",
                    "https://github.com/o/..", "file:///github.com/o/r", "https://github.com/orgs/example"]:
            self.assertFalse(bridge.collect([json.dumps({"url": url})])["repos"])

    def test_bad_input_and_empty_search(self):
        self.assertEqual(bridge.export({"query": "x", "candidates": []}, None, 1)["hits"], [])
        with self.assertRaises(ValueError):
            bridge.export({"query": "x", "error": "failure"}, None, 1)
        with self.assertRaises(ValueError):
            bridge.collect(["{}"])

    def test_paper_discovery(self):
        data = {"query": "masking", "papers": [
            {"title": "A", "doi": "10.1234/xyz", "arxiv_id": "2101.03961", "url": "https://example.org/a"},
            {"title": "B", "doi": None, "arxiv_id": "1706.03762", "url": "https://example.org/b"},
            {"title": "C", "doi": None, "arxiv_id": None, "url": "https://example.org/c"},
            {"title": "D", "doi": None, "arxiv_id": None, "url": None}],
            "web_hits": [{"title": "notes", "url": "https://example.org/notes"}], "warnings": []}
        record = bridge.export(data, None, 1)
        self.assertEqual(record["query"], "masking")
        self.assertEqual([hit["url"] for hit in record["hits"]],
                         ["https://doi.org/10.1234/xyz", "https://arxiv.org/abs/1706.03762",
                          "https://example.org/c", "https://example.org/notes"])

    def test_paper_citation(self):
        data = {"target": "10.1234/xyz", "direction": "cites", "warnings": [],
                "papers": [{"title": "A", "doi": "10.1234/xyz", "arxiv_id": None, "url": None},
                           {"title": "B", "doi": None, "arxiv_id": "2101.03961", "url": None}]}
        record = bridge.export(data, None, 5)
        self.assertEqual(record["query"], "10.1234/xyz")
        self.assertEqual([hit["url"] for hit in record["hits"]],
                         ["https://doi.org/10.1234/xyz", "https://arxiv.org/abs/2101.03961"])

    def test_paper_verify(self):
        data = {"target": "10.1234/xyz",
                "paper": {"title": "A", "doi": "10.1234/xyz", "arxiv_id": "2101.03961"},
                "clinical_trials": [{"nct_id": "NCT01234567", "title": "Trial"},
                                    {"nct_id": "NCT-not-a-trial"}],
                "forensics": {"extracted_refs": {"github_slugs": ["org/model"], "arxiv_ids": [], "dois": [],
                                                 "nct_ids": [], "cve_ids": ["CVE-2021-44228"],
                                                 "ghsa_ids": ["GHSA-jfh8-c2jp-5v3q"]}}}
        record = bridge.export(data, "retraction", 4)
        self.assertEqual([hit["url"] for hit in record["hits"]],
                         ["https://doi.org/10.1234/xyz",
                          "https://clinicaltrials.gov/study/NCT01234567",
                          "https://github.com/org/model",
                          "https://www.cve.org/CVERecord?id=CVE-2021-44228",
                          "https://github.com/advisories/GHSA-jfh8-c2jp-5v3q"])
        found = bridge.collect_extended([json.dumps(record)])
        self.assertEqual(found["repos"], ["org/model"])
        self.assertEqual(found["nct_ids"], ["NCT01234567"])
        self.assertEqual(found["cve_ids"], ["CVE-2021-44228"])
        self.assertEqual(found["ghsa_ids"], ["GHSA-jfh8-c2jp-5v3q"])

    def test_paper_verify_without_evidence(self):
        data = {"target": "10.1234/xyz", "paper": None, "clinical_trials": [], "forensics": None}
        self.assertEqual(bridge.export(data, "unknown", 1)["hits"], [])

    def test_model_search_and_recovered_pmids(self):
        data = {"query": "test", "artifacts": []}
        self.assertEqual(bridge.export(data, None, 1)["hits"], [])
        data["artifacts"] = [{"id": "a/b", "kind": "model"}, {"id": "a/c", "kind": "dataset"}]
        self.assertEqual([hit["url"] for hit in bridge.export(data, None, 1)["hits"]],
                         ["https://huggingface.co/a/b", "https://huggingface.co/datasets/a/c"])
        report = {"extracted_refs": {"pmids": ["1234"]}}
        self.assertEqual(bridge.export(report, "x", 1)["hits"][0]["url"],
                         "https://pubmed.ncbi.nlm.nih.gov/1234/")
        with self.assertRaises(ValueError):
            bridge.export({"extracted_refs": {"pmids": ["1/path"]}}, "x", 1)

    def test_balanced_doi_parentheses(self):
        links = ["[paper](https://doi.org/10.1234/study(2020)). https://doi.org/10.1234/a(b(c))"]
        self.assertEqual(bridge.collect(links, True)["dois"], ["10.1234/study(2020)", "10.1234/a(b(c))"])

    def test_model_verify(self):
        model = {"id": "openai/whisper-large-v3", "kind": "model",
                 "artifact": {"kind": "model", "id": "openai/whisper-large-v3"},
                 "linked_papers": [{"title": "P", "doi": None, "arxiv_id": "2212.04356", "url": None}]}
        self.assertEqual([hit["url"] for hit in bridge.export(model, "model", 1)["hits"]],
                         ["https://huggingface.co/openai/whisper-large-v3",
                          "https://arxiv.org/abs/2212.04356"])
        dataset = {"id": "sentence-transformers/all-MiniLM-L6-v2", "kind": "dataset",
                   "artifact": {"kind": "dataset", "id": "sentence-transformers/all-MiniLM-L6-v2"},
                   "linked_papers": []}
        self.assertEqual([hit["url"] for hit in bridge.export(dataset, "dataset", 1)["hits"]],
                         ["https://huggingface.co/datasets/sentence-transformers/all-MiniLM-L6-v2"])
        missing = {"id": "openai/whisper-large-v3", "kind": "model", "artifact": None, "linked_papers": []}
        self.assertEqual(bridge.export(missing, "absent", 1)["hits"], [])

    def test_advisory_verify(self):
        data = {"id": "CVE-2021-44228",
                "advisory": {"id": "CVE-2021-44228", "references": ["https://example.org/ref"]}}
        self.assertEqual([hit["url"] for hit in bridge.export(data, "log4j", 1)["hits"]],
                         ["https://example.org/ref", "https://osv.dev/vulnerability/CVE-2021-44228"])
        unknown = {"id": "CVE-2021-44228", "advisory": None}
        self.assertEqual([hit["url"] for hit in bridge.export(unknown, "unknown", 1)["hits"]],
                         ["https://osv.dev/vulnerability/CVE-2021-44228"])
        self.assertEqual(bridge.export({"id": "../CVE-2021-44228", "advisory": None}, "bad", 1)["hits"], [])
        odd = {"id": "CVE-2021-44228", "advisory": {"references": ["mailto:release@example.org"]}}
        self.assertEqual([hit["url"] for hit in bridge.export(odd, "odd", 1)["hits"]],
                         ["https://osv.dev/vulnerability/CVE-2021-44228"])

    def test_url_scrutiny(self):
        data = {"url": "https://example.org/doc",
                "document": {"url": "https://example.org/doc", "title": "Doc"},
                "forensics": {"extracted_refs": {"github_slugs": [], "dois": ["10.1234/a"],
                                                 "arxiv_ids": [], "nct_ids": ["NCT01234567"],
                                                 "cve_ids": [], "ghsa_ids": []}}}
        self.assertEqual([hit["url"] for hit in bridge.export(data, "page", 2)["hits"]],
                         ["https://example.org/doc", "https://doi.org/10.1234/a",
                          "https://clinicaltrials.gov/study/NCT01234567"])
        failed = {"url": "https://example.org/doc", "document": None, "forensics": None}
        self.assertEqual(bridge.export(failed, "failed", 2)["hits"], [])
        odd = {"url": "https://example.org/doc", "document": {"url": "mailto:release@example.org"}}
        self.assertEqual(bridge.export(odd, "odd", 2)["hits"], [])

    def test_bad_refs_raise(self):
        with self.assertRaises(ValueError):
            bridge.export({"extracted_refs": {"nct_ids": ["NCT12"]}}, "bad", 1)
        with self.assertRaises(ValueError):
            bridge.export({"extracted_refs": {"ghsa_ids": ["GHSA-nope"]}}, "bad", 1)


class ExtendedCollectTests(unittest.TestCase):
    lines = [json.dumps({"url": "https://huggingface.co/openai/whisper-large-v3"}),
             json.dumps({"url": "https://huggingface.co/datasets/sentence-transformers/all-MiniLM-L6-v2"}),
             json.dumps({"url": "https://clinicaltrials.gov/study/NCT01234567"}),
             json.dumps({"url": "https://nvd.nist.gov/vuln/detail/CVE-2021-44228"}),
             json.dumps({"url": "https://github.com/advisories/GHSA-jfh8-c2jp-5v3q"}),
             json.dumps({"url": "https://github.com/org/model"})]

    def test_base_output_is_unchanged(self):
        self.assertEqual(bridge.collect(self.lines),
                         {"repos": ["org/model"], "arxiv_ids": [], "dois": []})

    def test_extended_keys(self):
        found = bridge.collect_extended(self.lines)
        self.assertEqual(sorted(found), ["arxiv_ids", "cve_ids", "dois", "ghsa_ids",
                                         "hf_datasets", "hf_models", "nct_ids", "repos"])
        self.assertEqual(found["hf_models"], ["openai/whisper-large-v3"])
        self.assertEqual(found["hf_datasets"], ["sentence-transformers/all-MiniLM-L6-v2"])
        self.assertEqual(found["nct_ids"], ["NCT01234567"])
        self.assertEqual(found["cve_ids"], ["CVE-2021-44228"])
        self.assertEqual(found["ghsa_ids"], ["GHSA-jfh8-c2jp-5v3q"])
        self.assertEqual(found["repos"], ["org/model"])

    def test_extended_query_and_text(self):
        classic = bridge.collect_extended(
            [json.dumps({"url": "https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2019-0708"})])
        self.assertEqual(classic["cve_ids"], ["CVE-2019-0708"])
        text = bridge.collect_extended(
            ["[trial](https://clinicaltrials.gov/ct2/show/NCT04368728) [m](https://huggingface.co/org/model)"], True)
        self.assertEqual(text["nct_ids"], ["NCT04368728"])
        self.assertEqual(text["hf_models"], ["org/model"])
        self.assertEqual(bridge.collect(["https://huggingface.co/papers/2101.03961"], True)["arxiv_ids"],
                         ["2101.03961"])

    def test_extended_reserved_and_duplicates(self):
        found = bridge.collect_extended(
            [json.dumps({"url": "https://huggingface.co/datasets"}),
             json.dumps({"url": "https://huggingface.co/spaces/org/demo"}),
             json.dumps({"url": "https://huggingface.co/OpenAI/Whisper-large-v3"}),
             json.dumps({"url": "https://clinicaltrials.gov/about"})])
        self.assertEqual(found["hf_models"], ["OpenAI/Whisper-large-v3"])
        self.assertEqual(found["hf_datasets"], [])
        self.assertEqual(found["nct_ids"], [])

    def test_cli_flag(self):
        payload = "\n".join(self.lines) + "\n"
        extended = subprocess.run([sys.executable, str(SCRIPT), "collect", "--extended"],
                                  input=payload, capture_output=True, text=True, check=True)
        self.assertEqual(json.loads(extended.stdout)["nct_ids"], ["NCT01234567"])
        base = subprocess.run([sys.executable, str(SCRIPT), "collect"],
                              input=payload, capture_output=True, text=True, check=True)
        self.assertEqual(json.loads(base.stdout), {"repos": ["org/model"], "arxiv_ids": [], "dois": []})
