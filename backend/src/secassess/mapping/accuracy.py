"""Measure mapping accuracy against labelled ground truth (reproducible, deterministic)."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass

from secassess.contracts.mapping import ApplicationGraph, EdgeKind, FeatureType, NodeKind


@dataclass(frozen=True)
class AccuracyReport:
    support: int  # truth items present in the graph
    correct: int
    missing: tuple[str, ...]  # truth items not present in the graph
    errors: tuple[tuple[str, str, str], ...]  # (item, expected, predicted)

    @property
    def accuracy(self) -> float | None:
        return None if self.support == 0 else round(self.correct / self.support, 4)

    @property
    def recall(self) -> float:
        total = self.support + len(self.missing)
        return 0.0 if total == 0 else round(self.support / total, 4)


def feature_accuracy(
    graph: ApplicationGraph, truth: Mapping[str, FeatureType]
) -> AccuracyReport:
    nodes = {n.id: n for n in graph.nodes}
    predicted: dict[str, str] = {}
    for e in graph.edges:
        src = nodes[e.source]
        if e.kind is EdgeKind.BELONGS_TO and src.kind is NodeKind.ENDPOINT:
            predicted[src.label] = str(nodes[e.target].attributes.get("feature_type"))
    return _score(predicted, {k: v.value for k, v in truth.items()})


def auth_accuracy(graph: ApplicationGraph, truth: Mapping[str, str]) -> AccuracyReport:
    nodes = {n.id: n for n in graph.nodes}
    predicted = {
        nodes[e.source].label: str(nodes[e.target].attributes.get("requirement"))
        for e in graph.edges if e.kind is EdgeKind.REQUIRES
    }
    return _score(predicted, dict(truth))


def _score(predicted: Mapping[str, str], truth: Mapping[str, str]) -> AccuracyReport:
    present = [k for k in sorted(truth) if k in predicted]
    errors = tuple((k, truth[k], predicted[k]) for k in present if predicted[k] != truth[k])
    return AccuracyReport(
        support=len(present), correct=len(present) - len(errors),
        missing=tuple(k for k in sorted(truth) if k not in predicted), errors=errors,
    )
