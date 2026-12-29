"""Matched benchmark for detecting reused image regions.

Builds synthetic paper folders from real published figures, plants one known
manipulation in each positive case, and runs both tools on identical files.

    python bench.py build --figures DIR --out DIR --split dev|test
    python bench.py run --cases DIR --mekiki BIN --science-audit BIN --out results.json
    python bench.py score --results results.json

See PREREGISTRATION.md for the fixed rules.
"""

import argparse
import hashlib
import json
import math
import os
import random
import subprocess
import time
from tempfile import TemporaryDirectory
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import numpy as np
from PIL import Image, ImageEnhance, ImageOps

SIZE = 200
KINDS = [
    "exact",
    "jpeg_contrast",
    "rotate90",
    "mirror",
    "rotate17",
    "downscale",
    "overlap60",
    "overlap50",
    "overlap35",
    "copy_move",
]
PER_KIND = {"dev": 10, "test": 40}
NEGATIVES = {"dev": 40, "test": 200}


def textured(gray):
    """Accept photographic crops and reject plots, text, and blank areas."""
    white = (gray >= 245).mean()
    if white > 0.06 or gray.std() < 8:
        return False
    blocks = gray.reshape(10, 20, 10, 20)
    return (blocks.std(axis=(1, 3)) > 3).mean() > 0.6


def crops(paper, rng):
    """Non-overlapping photographic crops, twice as wide to allow overlaps."""
    found = []
    for path in sorted(paper.glob("*.png")):
        image = Image.open(path).convert("RGB")
        gray = np.asarray(image.convert("L")).astype(float)
        spots = [
            (x, y)
            for y in range(0, image.height - SIZE + 1, SIZE // 2)
            for x in range(0, image.width - 2 * SIZE + 1, SIZE // 2)
        ]
        rng.shuffle(spots)
        taken = []
        for x, y in spots:
            if any(abs(x - a) < 2 * SIZE and abs(y - b) < SIZE for a, b in taken):
                continue
            if textured(gray[y : y + SIZE, x : x + SIZE]) and textured(
                gray[y : y + SIZE, x + SIZE : x + 2 * SIZE]
            ):
                taken.append((x, y))
                found.append(image.crop((x, y, x + 2 * SIZE, y + SIZE)))
            if len(taken) >= 5:
                break
    return found


def left(wide, shift=0):
    return wide.crop((shift, 0, shift + SIZE, SIZE))


def alter(kind, wide, rng):
    base = left(wide)
    if kind == "exact":
        return base
    if kind == "jpeg_contrast":
        return ImageEnhance.Brightness(ImageEnhance.Contrast(base).enhance(0.75)).enhance(1.1)
    if kind == "rotate90":
        return base.rotate(rng.choice([90, 180, 270]))
    if kind == "mirror":
        return ImageOps.mirror(base)
    if kind == "rotate17":
        side = int(SIZE / (math.cos(math.radians(17)) + math.sin(math.radians(17))))
        edge = (SIZE - side) // 2
        turned = base.rotate(17, resample=Image.BICUBIC)
        return turned.crop((edge, edge, edge + side, edge + side)).resize((SIZE, SIZE), Image.BICUBIC)
    if kind == "downscale":
        return base.resize((int(SIZE * 0.6),) * 2, Image.LANCZOS)
    if kind.startswith("overlap"):
        return left(wide, SIZE - overlap_width(kind))
    raise ValueError(kind)


def overlap_width(kind):
    return SIZE * int(kind.removeprefix("overlap")) // 100


def expected_regions(kind, first, second):
    a, b = first.copy(), second.copy()
    if kind.startswith("overlap"):
        shared = overlap_width(kind)
        a[0], b[2] = a[2] - shared, b[0] + shared
    return [["fig1.jpg", a], ["fig2.jpg", b]]


def paper_groups(pools, rng):
    """Keep every paper in one independent resampling unit."""
    names = sorted(pools)
    rng.shuffle(names)
    groups, pending = [], []
    available = 0
    for name in names:
        pending.append(name)
        available += min(4, len(pools[name]))
        if available >= 8:
            groups.append(pending)
            pending, available = [], 0
    if not groups:
        raise ValueError("need eight crops under the four-per-paper quota")
    groups[-1].extend(pending)
    return groups


def sample_case(pools, group, paper, rng):
    samples = {
        name: [(name, crop) for crop in rng.sample(pools[name], min(4, len(pools[name])))]
        for name in group
    }
    source = samples[paper].pop()
    return [source, *rng.sample([pair for pool in samples.values() for pair in pool], 7)]


def compose(panels, path):
    """Lay panels out in a white 2x2 plate, as in a published figure."""
    gap = 24
    plate = Image.new("RGB", (2 * SIZE + 3 * gap, 2 * SIZE + 3 * gap), "white")
    boxes = []
    for i, panel in enumerate(panels):
        x, y = gap + (i % 2) * (SIZE + gap), gap + (i // 2) * (SIZE + gap)
        plate.paste(panel, (x, y))
        boxes.append([x, y, x + panel.width, y + panel.height])
    plate.save(path, quality=88)
    return boxes


def build(args):
    papers = sorted(p for p in Path(args.figures).iterdir() if p.is_dir())
    # Split by paper so no source image informs both tuning and scoring.
    side = {
        p.name: "dev" if int(hashlib.sha256(p.name.encode()).hexdigest(), 16) % 3 == 0 else "test"
        for p in papers
    }
    rng = random.Random(20261228 if args.split == "test" else 1)
    pools = {p.name: crops(p, rng) for p in papers if side[p.name] == args.split}
    pools = {name: pool for name, pool in pools.items() if pool}
    print({name: len(pool) for name, pool in pools.items()})
    groups = paper_groups(pools, rng)
    out = Path(args.out)
    truth = {}
    jobs = [(kind, i) for kind in KINDS for i in range(PER_KIND[args.split])]
    jobs += [("negative", i) for i in range(NEGATIVES[args.split])]
    for kind, i in jobs:
        cluster = i % len(groups)
        group = groups[cluster]
        paper = rng.choice(group)
        sampled = sample_case(pools, group, paper, rng)
        provenance = [name for name, _ in sampled]
        picks = [crop for _, crop in sampled]
        first, second = [left(p) for p in picks[:4]], [left(p) for p in picks[4:]]
        slot, target = rng.randrange(4), rng.randrange(4)
        first[0], first[slot] = first[slot], first[0]
        provenance[0], provenance[slot] = provenance[slot], provenance[0]
        case = out / f"{kind}_{i:03d}"
        case.mkdir(parents=True, exist_ok=True)
        if kind == "copy_move":
            side_len = 70
            sx, sy = rng.randrange(0, 40), rng.randrange(0, SIZE - side_len)
            tx, ty = rng.randrange(115, SIZE - side_len + 1), rng.randrange(0, SIZE - side_len)
            patch = first[slot].crop((sx, sy, sx + side_len, sy + side_len))
            first[slot] = first[slot].copy()
            first[slot].paste(patch, (tx, ty))
        elif kind != "negative":
            second[target] = alter(kind, picks[0], rng)
            provenance[4 + target] = paper
        a = compose(first, case / "fig1.jpg")
        b = compose(second, case / "fig2.jpg")
        entry = {
            "kind": kind,
            "paper": paper,
            "papers": sorted(set(provenance)),
            "panel_papers": provenance,
            "cluster": cluster,
            "expect": [],
        }
        if kind == "copy_move":
            x, y = a[slot][:2]
            entry["expect"] = [
                ["fig1.jpg", [x + sx, y + sy, x + sx + side_len, y + sy + side_len]],
                ["fig1.jpg", [x + tx, y + ty, x + tx + side_len, y + ty + side_len]],
            ]
        elif kind != "negative":
            entry["expect"] = expected_regions(kind, a[slot], b[target])
        truth[case.name] = entry
    (out / "truth.json").write_text(json.dumps(truth, indent=1))
    print(len(truth), "cases")


def review_level(row):
    level = str(row.get("severity", row.get("level", ""))).lower()
    if level in {"info", "informational", "note", "debug", "none"}:
        return False
    if level in {"low", "medium", "moderate", "high", "critical", "review", "warn", "warning", "error"}:
        return True
    if not level and isinstance(row.get("review"), bool):
        return row["review"]
    raise ValueError(f"missing or unknown finding level {level!r}")


def pair_regions(names, boxes):
    if len(names) != len(boxes):
        raise ValueError(
            f"mismatched region counts: {len(names)} figure(s) vs {len(boxes)} box(es)"
        )
    return [[Path(n).name, b] for n, b in zip(names, boxes)]


def run_mekiki(binary, case):
    out = subprocess.run(
        [binary, "--json", "scrutinize", str(case)], capture_output=True, text=True, timeout=60
    )
    if out.returncode not in (0, 2):
        out.check_returncode()
    report = json.loads(out.stdout)
    if report.get("files_skipped") or len(report["files"]) != 2:
        raise ValueError("incomplete plate examination")
    hits = []
    for source in [report["cross_file"], *report["files"]]:
        for f in source["findings"]:
            if f["category"] == "image_forensics":
                e = f["evidence"]
                hits.append(
                    {
                        "rule": f["rule_id"],
                        "evidence": {k: v for k, v in e.items() if k.startswith("ma") or k.startswith("me")},
                        "review": review_level(f),
                        "regions": pair_regions(e["figures"], e["regions_xyxy"]),
                    }
                )
    return hits


def run_science_audit(binary, case):
    # Scanner output must never become an input to the other adapter.
    with TemporaryDirectory() as path:
        out = Path(path) / "results.jsonl"
        subprocess.run(
            [binary, "scan", "--input", str(case), "--modules", "image", "--out", str(out)],
            capture_output=True,
            text=True,
            timeout=60,
            check=True,
        )
        lines = out.read_text().splitlines()
    hits = []
    for line in lines:
        row = json.loads(line)
        e = row.get("evidence", row.get("detail", row))
        boxes = [[x, y, x + w, y + h] for x, y, w, h in e["xywh"]]
        hits.append(
            {
                "rule": row.get("rule"),
                "review": review_level(row),
                "regions": pair_regions(e["assets"], boxes),
            }
        )
    return hits


def run(args):
    root = Path(args.cases)
    truth = json.loads((root / "truth.json").read_text())
    tools = {
        "mekiki": lambda c: run_mekiki(args.mekiki, c),
        "science_audit": lambda c: run_science_audit(args.science_audit, c),
    }

    def job(item):
        index, (name, entry) = item
        row = {"case": name, **entry, "hits": {}, "error": {}, "seconds": {}}
        order = list(tools) if index % 2 == 0 else list(tools)[::-1]
        for tool in order:
            start = time.monotonic()
            try:
                hits = tools[tool](root / name)
                for hit in hits:
                    regions = hit["regions"]
                    if len(regions) != 2 or any(
                        len(box) != 4 or not all(map(math.isfinite, box))
                        or box[0] >= box[2] or box[1] >= box[3]
                        for _, box in regions
                    ):
                        raise ValueError("invalid paired image regions")
                row["hits"][tool] = hits
            except Exception as error:
                row["error"][tool] = repr(error)[:300]
                row["hits"][tool] = []
            row["seconds"][tool] = round(time.monotonic() - start, 3)
        return row

    with ThreadPoolExecutor(max(1, (os.cpu_count() or 4) // 4)) as pool:
        rows = list(pool.map(job, enumerate(truth.items())))
    Path(args.out).write_text("[\n" + ",\n".join(json.dumps(r) for r in rows) + "\n]\n")


def covers(region, expected):
    name, (x0, y0, x1, y1) = region
    want, (a0, b0, a1, b1) = expected
    if name != want:
        return False
    cx, cy = (x0 + x1) / 2, (y0 + y1) / 2
    return a0 <= cx < a1 and b0 <= cy < b1


def detected(row, tool):
    if tool in row.get("error", {}):
        return False
    for hit in row["hits"][tool]:
        if not hit["review"]:
            continue
        r, e = hit["regions"], row["expect"]
        if (covers(r[0], e[0]) and covers(r[1], e[1])) or (
            covers(r[0], e[1]) and covers(r[1], e[0])
        ):
            return True
    return False


def rate(k, n):
    return f"{k}/{n} = {100 * k / n:.1f}%" if n else "0/0 unavailable"


def paired_inference(positives, draws=10000):
    clusters = defaultdict(list)
    for row in positives:
        clusters[row["cluster"]].append(
            detected(row, "mekiki") - detected(row, "science_audit")
        )
    totals = [(sum(values), len(values)) for values in clusters.values()]
    numerator = sum(d for d, _ in totals)
    estimate = numerator / len(positives)
    n = len(totals)
    if n < 2:
        return estimate, n, None, None
    rng = random.Random(0)
    pooled = []
    extreme = 0
    for _ in range(draws):
        sample = rng.choices(totals, k=n)
        pooled.append(sum(d for d, _ in sample) / sum(size for _, size in sample))
        # Swap tool labels for the whole cluster under paired exchangeability.
        signed = sum(rng.choice((-d, d)) for d, _ in totals)
        extreme += abs(signed) >= abs(numerator)
    return estimate, n, np.percentile(pooled, [2.5, 97.5]), (1 + extreme) / (1 + draws)


def score(args):
    rows = json.loads(Path(args.results).read_text())
    tools = ["mekiki", "science_audit"]
    groups = defaultdict(list)
    owner = {}
    for row in rows:
        groups[row["kind"]].append(row)
        if not row.get("papers") or set(row["papers"]) != set(row["panel_papers"]):
            raise ValueError("missing paper provenance, rebuild the cases")
        if len(row["panel_papers"]) != 8 or row["paper"] not in row["papers"]:
            raise ValueError("invalid panel provenance")
        if row["kind"] == "negative" and any(
            row["panel_papers"].count(paper) > 4 for paper in row["papers"]
        ):
            raise ValueError("negative case exceeds four crops per paper")
        for paper in row["papers"]:
            if owner.setdefault(paper, row["cluster"]) != row["cluster"]:
                raise ValueError("a paper crosses independent clusters")
    positives = [r for r in rows if r["kind"] != "negative"]
    negatives = groups["negative"]
    for tool in tools:
        for name, cases in [("overall", rows), ("positive", positives), ("negative", negatives)]:
            done = sum(tool not in r["error"] for r in cases)
            print(f"completion {name} {tool}: {rate(done, len(cases))}")
        completed = [r for r in negatives if tool not in r["error"]]
        alarms = sum(any(h["review"] for h in r["hits"][tool]) for r in completed)
        print(f"false alarms {tool}: {rate(alarms, len(completed))}")
    for kind in [*KINDS, "all"]:
        part = positives if kind == "all" else groups[kind]
        if part:
            print(kind, *(f"{t}: {rate(sum(detected(r, t) for r in part), len(part))}"
                          for t in tools), sep=" | ")
    if positives:
        estimate, n, interval, p = paired_inference(positives)
        print(f"pooled recall difference: {estimate:+.3f} ({n} paper clusters)")
        if interval is None:
            print("inconclusive: insufficient independent clusters")
        else:
            print(f"95% cluster CI [{interval[0]:+.3f}, {interval[1]:+.3f}], paired p = {p:.4g}")
    if any(row["error"] for row in rows):
        print("inconclusive: incomplete evaluations")


def main():
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="command", required=True)
    p = sub.add_parser("build")
    p.add_argument("--figures", required=True)
    p.add_argument("--out", required=True)
    p.add_argument("--split", choices=["dev", "test"], required=True)
    p = sub.add_parser("run")
    p.add_argument("--cases", required=True)
    p.add_argument("--mekiki", required=True)
    p.add_argument("--science-audit", required=True)
    p.add_argument("--out", required=True)
    p = sub.add_parser("score")
    p.add_argument("--results", required=True)
    args = parser.parse_args()
    {"build": build, "run": run, "score": score}[args.command](args)


if __name__ == "__main__":
    main()
