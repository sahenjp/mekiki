# Figure reuse benchmark

## Scope and sampling

This amended protocol applies to newly generated cases. Earlier results used
different overlap labels and sampling units and cannot answer this question.
Does `mekiki scrutinize` have higher pooled recall than
`science-audit-scanners scan --modules image` (commit `bea3f16`) without a
higher observed false alarm rate?

1. Assign PLOS ONE source paper IDs by SHA-256 modulo three. Remainder zero
   selects development (seed 1), all others select test (seed 20261228).
   Tune only on development. Freeze binaries and inputs before one test run.
2. Shuffle eligible papers within each split. Form disjoint groups until each
   supplies eight distinct crops under a four-crop cap per paper. Merge the
   final short group into the preceding one. Assign cases round-robin within
   each kind. Reuse of papers across cases stays inside a single group.
3. Each case contains two JPEG plates, each with four panels. Record all
   contributing IDs and the paper of each final panel in row-major order,
   first plate first. The planted copy inherits the source ID.
4. Generate 40 test positives per kind (10 development) for exact copy,
   brightness and contrast change, right-angle rotation, mirroring, 17 degree
   rotation with crop, 0.6x downscale, 60%, 50% and 35% overlap, and a 70 px
   square copy-move. Generate 200 test negatives (40 development), each with
   eight distinct crops and at most four from any one paper.

## Evaluation

Run both scanners on identical files with matched hardware, thread limits and
cold process starts. Alternate order by case, allow 60 seconds per invocation
and record elapsed wall time, errors and hits. Before comparison, check paired
identical outputs, known matches, off-strip regions and failed evaluations.

Both adapters exclude informational, note, debug and none levels. Low or
higher, review, warn, warning and error are eligible. Accept an explicit review
boolean if no level is known. Unclassified findings or malformed region pairs
make the evaluation incomplete. Count a detection only when both region centers
in one eligible hit fall inside the expected rectangles, in either order.
Coordinates include the left and top edges and exclude the right and bottom.
For overlap, use the right strip of the first panel and the left strip of the
second (120, 100 or 70 px respectively). Use the planted squares for copy-move.

Report completion by tool overall and separately by class. Failed positives
count as misses. The false alarm rate counts completed negatives with any
eligible hit divided by completed negatives for that tool. Report unavailable
when the denominator is zero. Any incomplete evaluation precludes a win.

## Inference

The sole primary estimand is the difference in pooled positive recall
(mekiki minus science-audit). Each case contributes its paired detection
difference. The independent unit is the disjoint group of contributing papers.
Draw as many groups as observed with replacement 10,000 times (seed 0).
For each draw divide the sum of sampled differences by the sum of sampled
case counts. Report the 2.5th and 97.5th percentiles. For a two-sided paired
randomization test, swap tool labels independently by whole group for 10,000
draws. Under label exchangeability use (1 + draws at least as extreme in
absolute pooled difference) / 10001. Fewer than two groups is inconclusive.

A win requires complete evaluations, a positive lower interval bound, paired
p below 0.05 and no increase in observed false alarm rate. Report all kinds
descriptively. The authors selected the manipulations. Overlap and copy-move
fall outside the documented scope of science-audit.
