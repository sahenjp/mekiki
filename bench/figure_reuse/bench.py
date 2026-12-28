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
            for y in range(0, image.height - SIZE, SIZE // 2)
            for x in range(0, image.width - 2 * SIZE, SIZE // 2)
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
    if kind == "overlap60":
        return left(wide, int(SIZE * 0.40))
    if kind == "overlap35":
        return left(wide, int(SIZE * 0.65))
    raise ValueError(kind)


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
    names = sorted(pools)
    out = Path(args.out)
    truth = {}
    jobs = [(kind, i) for kind in KINDS for i in range(PER_KIND[args.split])]
    jobs += [("negative", i) for i in range(NEGATIVES[args.split])]
    for kind, i in jobs:
        paper = names[i % len(names)]
        others = [p for name in names if name != paper for p in pools[name]]
        own = rng.sample(pools[paper], min(4, len(pools[paper])))
        # The planted source comes first; neighbors from the same paper make it harder.
        picks = own + rng.sample(others, 8 - len(own))
        rest = picks[1:]
        rng.shuffle(rest)
        picks = [picks[0], *rest]
        first, second = [left(p) for p in picks[:4]], [left(p) for p in picks[4:]]
        slot, target = rng.randrange(4), rng.randrange(4)
        first[0], first[slot] = first[slot], first[0]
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
        a = compose(first, case / "fig1.jpg")
        b = compose(second, case / "fig2.jpg")
        entry = {"kind": kind, "paper": paper, "expect": []}
        if kind == "copy_move":
            x, y = a[slot][:2]
            entry["expect"] = [
                ["fig1.jpg", [x + sx, y + sy, x + sx + side_len, y + sy + side_len]],
                ["fig1.jpg", [x + tx, y + ty, x + tx + side_len, y + ty + side_len]],
            ]
        elif kind != "negative":
            entry["expect"] = [["fig1.jpg", a[slot]], ["fig2.jpg", b[target]]]
        truth[case.name] = entry
    (out / "truth.json").write_text(json.dumps(truth, indent=1))
    print(len(truth), "cases")


def run_mekiki(binary, case):
    out = subprocess.run(
        [binary, "--json", "scrutinize", str(case)], capture_output=True, text=True, timeout=60
    )
    report = json.loads(out.stdout)
    hits = []
    for source in [report["cross_file"], *report["files"]]:
        for f in source["findings"]:
            if f["category"] == "image_forensics":
                e = f["evidence"]
                hits.append(
                    {
                        "rule": f["rule_id"],
                        "evidence": {k: v for k, v in e.items() if k.startswith("ma") or k.startswith("me")},
                        "review": f["severity"].lower() != "info",
                        "regions": [
                            [Path(n).name, r] for n, r in zip(e["figures"], e["regions_xyxy"])
                        ],
                    }
                )
    return hits


def run_science_audit(binary, case):
    out = case / ".sa.jsonl"
    out.unlink(missing_ok=True)
    subprocess.run(
        [binary, "scan", "--input", str(case), "--modules", "image", "--out", str(out)],
        capture_output=True,
        text=True,
        timeout=60,
        check=True,
    )
    hits = []
    for line in out.read_text().splitlines():
        row = json.loads(line)
        e = row.get("evidence", row.get("detail", row))
        boxes = [[x, y, x + w, y + h] for x, y, w, h in e["xywh"]]
        hits.append(
            {
                "rule": row.get("rule"),
                "review": True,
                "regions": [[Path(a).name, b] for a, b in zip(e["assets"], boxes)],
            }
        )
    out.unlink()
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
            start = time.time()
            try:
                row["hits"][tool] = tools[tool](root / name)
            except Exception as error:  # recorded and scored as a miss
                row["error"][tool] = repr(error)[:300]
                row["hits"][tool] = []
            row["seconds"][tool] = round(time.time() - start, 3)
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
    margin = 0.1 * (a1 - a0)
    return a0 - margin <= cx <= a1 + margin and b0 - margin <= cy <= b1 + margin


def detected(row, tool):
    for hit in row["hits"][tool]:
        if not hit["review"]:
            continue
        r, e = hit["regions"], row["expect"]
        if (covers(r[0], e[0]) and covers(r[1], e[1])) or (
            covers(r[0], e[1]) and covers(r[1], e[0])
        ):
            return True
    return False


def wilson(k, n):
    z, p = 1.959964, k / n
    mid = (p + z * z / (2 * n)) / (1 + z * z / n)
    half = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / (1 + z * z / n)
    return f"{k}/{n} = {100 * p:.1f}% [{100 * (mid - half):.1f}, {100 * (mid + half):.1f}]"


def mcnemar(b, c):
    n = b + c
    if n == 0:
        return 1.0
    return min(1.0, 2 * sum(math.comb(n, i) for i in range(min(b, c) + 1)) / 2**n)


def score(args):
    rows = json.loads(Path(args.results).read_text())
    tools = ["mekiki", "science_audit"]
    groups = defaultdict(list)
    for row in rows:
        groups[row["kind"]].append(row)
    positives = [r for r in rows if r["kind"] != "negative"]
    for kind in [*KINDS, "all"]:
        part = positives if kind == "all" else groups[kind]
        print(kind, *(f"{t}: {wilson(sum(detected(r, t) for r in part), len(part))}" for t in tools), sep=" | ")
    wins = [(detected(r, "mekiki"), detected(r, "science_audit")) for r in positives]
    b, c = sum(a and not s for a, s in wins), sum(s and not a for a, s in wins)
    print(f"discordant: mekiki only {b}, science_audit only {c}, exact McNemar p = {mcnemar(b, c):.2g}")
    negatives = groups["negative"]
    for t in tools:
        k = sum(any(h["review"] for h in r["hits"][t]) for r in negatives)
        print(f"false alarms {t}: {wilson(k, len(negatives))}")
        print(f"errors {t}: {sum(bool(r['error'].get(t)) for r in rows)}")
    by_paper = defaultdict(list)
    for r in positives:
        by_paper[r["paper"]].append(detected(r, "mekiki") - detected(r, "science_audit"))
    means = [np.mean(v) for v in by_paper.values()]
    draws = np.random.default_rng(0).choice(means, (10000, len(means))).mean(axis=1)
    low, high = np.percentile(draws, [2.5, 97.5])
    print(f"recall difference by paper (n={len(means)}): {np.mean(means):+.3f} [{low:+.3f}, {high:+.3f}]")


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
