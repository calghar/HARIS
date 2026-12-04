---
title: What the benchmarks measure
description: Interpret HARIS benchmark precision, recall and evidence limits without treating them as production guarantees.
---

HARIS benchmarks compare saved findings with labelled weaknesses in deliberately vulnerable applications and controlled fixtures. The labels describe the cases in the benchmark. For third-party applications, the labels cover a selected set of known weaknesses, so an unlabelled real issue can count as a false positive.

## How to read the measures

The scorer counts duplicate observations once and excludes cases marked to be ignored. Precision measures the share of non-refuted findings that match a label. Verified precision applies the same test to the verified subset and is unavailable when that subset is empty.

Recall measures the share of labelled weaknesses with a matching observation. That measure includes matches HARIS later refutes. Recall describes what the tools surfaced, even when verification did not retain it.

## Limits on comparison

Counts matter alongside ratios. An empty set can yield a full precision or recall value by convention. A rate based on a small set says little about broader performance.

Comparable runs need the same application version, labels and scope. Differences in scanner availability, settings or verification can change the measures. Benchmark scores do not estimate coverage for another application or replace review of an individual [report](https://calghar.github.io/HARIS/explanation/reading-reports/).
