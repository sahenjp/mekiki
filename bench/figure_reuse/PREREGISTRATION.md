# Figure reuse benchmark: fixed rules

Written before the test split was built or run.

- **Question:** does `mekiki scrutinize <dir>` find more planted image reuse than `science-audit-scanners scan --modules image` (commit `bea3f16`), without raising more false alarms?
- **Input:** two JPEG plates per case, each with four 200 px photographic crops from open-access PLOS ONE figures. Both tools read the same files.
- **Split:** source papers are assigned to `dev` or `test` by a hash of their identifier. Thresholds may be tuned on `dev` only. The `test` split is run once per released algorithm.
- **Positives (test):** 40 cases for each of nine manipulations: exact copy, contrast change, 90/180/270 degree rotation, mirror, 17 degree rotation with crop, 0.6x downscale, 60% overlap, 35% overlap, and a 70 px copy-move inside one panel.
- **Negatives (test):** 200 cases of eight distinct crops. Up to four crops in every case come from the same paper.
- **Detection:** one review-level finding whose two regions are centered on the two planted regions. Informational findings do not count. Errors and timeouts count as misses.
- **False alarm:** any review-level image finding in a negative case.
- **Primary outcome:** pooled recall difference, exact McNemar test at 0.05, plus a bootstrap interval over source papers, which are the independent units.
- **Win condition:** the recall difference is positive with its interval above zero, and the false alarm rate of `mekiki` is not higher than that of `science-audit`.
- **Known bias:** the manipulations were chosen by the authors of `mekiki`. Overlap and copy-move are outside the documented scope of `science-audit`, so per-manipulation results are always reported next to the pooled one.
