"""Isolation Forest and first-order Markov sequence models per Watchtower project."""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass
import math
from pathlib import Path
from typing import Any

import joblib
import numpy as np
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler

from features import extract_sequence_tokens, extract_session_features


@dataclass
class MarkovSequenceModel:
    """First-order Markov chain with add-one Laplace smoothing over session transitions."""

    vocab: set[str]
    transition_counts: dict[str, dict[str, int]]
    row_totals: dict[str, int]
    p99_surprise: float

    @classmethod
    def fit(cls, sessions: list[list[dict[str, Any]]]) -> "MarkovSequenceModel":
        vocab: set[str] = {"<START>", "<END>", "<UNK>"}
        transition_counts: dict[str, dict[str, int]] = defaultdict(lambda: defaultdict(int))
        row_totals: dict[str, int] = defaultdict(int)

        token_seqs = [extract_sequence_tokens(sess) for sess in sessions if sess]
        for seq in token_seqs:
            for tok in seq:
                vocab.add(tok)
            for i in range(len(seq) - 1):
                src, dst = seq[i], seq[i + 1]
                transition_counts[src][dst] += 1
                row_totals[src] += 1

        plain_counts = {k: dict(v) for k, v in transition_counts.items()}
        plain_totals = dict(row_totals)

        model = cls(
            vocab=vocab,
            transition_counts=plain_counts,
            row_totals=plain_totals,
            p99_surprise=0.0,
        )
        surprises: list[float] = []
        for seq in token_seqs:
            surprises.append(model.score_sequence(seq))
            end_limit = len(seq) - 1 if seq[-1] == "<END>" else len(seq)
            for k in range(2, end_limit + 1):
                surprises.append(model.score_sequence(seq[:k]))
        model.p99_surprise = float(np.percentile(surprises, 99)) if surprises else 0.0
        return model

    def transition_prob(self, src: str, dst: str) -> float:
        vocab_size = max(1, len(self.vocab))
        src_key = src if src in self.transition_counts else "<UNK>"
        dst_key = dst if dst in self.vocab else "<UNK>"
        count = self.transition_counts.get(src_key, {}).get(dst_key, 0)
        total = self.row_totals.get(src_key, 0)
        return (count + 1.0) / (total + vocab_size)

    def score_sequence(self, tokens: list[str]) -> float:
        if len(tokens) < 2:
            return 0.0
        losses = []
        for i in range(len(tokens) - 1):
            p = self.transition_prob(tokens[i], tokens[i + 1])
            losses.append(-math.log2(max(p, 1e-12)))
        return sum(losses) / len(losses)

    def score_events(self, events: list[dict[str, Any]]) -> float:
        return self.score_sequence(extract_sequence_tokens(events))


@dataclass
class ProjectMlBundle:
    """Trained Isolation Forest + Markov sequence model artifacts for one project."""

    project_id: str
    scaler: StandardScaler
    isolation_forest: IsolationForest
    sorted_train_neg_scores: np.ndarray
    markov: MarkovSequenceModel
    sessions_trained: int


def train_project_bundle(project_id: str, sessions: list[list[dict[str, Any]]]) -> ProjectMlBundle:
    """Fit Isolation Forest and Markov chain models on historical session event lists."""
    valid_sessions = [s for s in sessions if len(s) > 0]
    if len(valid_sessions) < 5:
        raise ValueError("At least 5 non-empty sessions are required to train ML models")

    matrix = np.array([extract_session_features(s) for s in valid_sessions], dtype=float)
    # Prevent scikit-learn tree splitters from ignoring constant features (e.g. uniform baseline traffic)
    rng = np.random.default_rng(42)
    col_stds = np.std(matrix, axis=0)
    zero_var_cols = np.where(col_stds < 1e-6)[0]
    if len(zero_var_cols) > 0:
        for col_idx in zero_var_cols:
            matrix[:, col_idx] = matrix[:, col_idx] + rng.normal(0.0, 1e-4, size=len(valid_sessions))

    scaler = StandardScaler()
    scaled = scaler.fit_transform(matrix)

    forest = IsolationForest(
        n_estimators=100,
        contamination="auto",
        random_state=42,
    )
    forest.fit(scaled)

    # Higher negative decision score => more anomalous
    neg_scores = -forest.decision_function(scaled)
    sorted_neg_scores = np.sort(neg_scores)

    markov = MarkovSequenceModel.fit(valid_sessions)

    return ProjectMlBundle(
        project_id=project_id,
        scaler=scaler,
        isolation_forest=forest,
        sorted_train_neg_scores=sorted_neg_scores,
        markov=markov,
        sessions_trained=len(valid_sessions),
    )


def score_session_with_bundle(
    bundle: ProjectMlBundle, events: list[dict[str, Any]]
) -> dict[str, Any]:
    """Score one session and emit ml_anomaly / sequence_surprise candidates per Section 9.7."""
    features = np.array([extract_session_features(events)], dtype=float)
    scaled = bundle.scaler.transform(features)
    neg_score = float(-bundle.isolation_forest.decision_function(scaled)[0])

    n = max(1, len(bundle.sorted_train_neg_scores))
    pos = int(np.searchsorted(bundle.sorted_train_neg_scores, neg_score, side="right"))
    anomaly_rank = min(1.0, max(0.0, pos / n))

    surprise = bundle.markov.score_events(events)

    signals: list[dict[str, Any]] = []
    ml_triggered = anomaly_rank >= 0.97
    if ml_triggered:
        prob = min(0.60, max(0.30, 0.30 + 0.30 * (anomaly_rank - 0.97) / 0.03))
        signals.append(
            {
                "detector": "ml_isolation_forest",
                "signal_type": "ml_anomaly",
                "probability": round(prob, 4),
                "evidence": {
                    "anomaly_rank": round(anomaly_rank, 4),
                    "features": [round(float(x), 4) for x in features[0]],
                },
                "summary": f"Session Isolation Forest anomaly rank {anomaly_rank:.3f} exceeded 0.97 threshold",
            }
        )

    seq_triggered = surprise > bundle.markov.p99_surprise and bundle.markov.p99_surprise > 0.0
    if seq_triggered:
        signals.append(
            {
                "detector": "ml_markov_sequence",
                "signal_type": "sequence_surprise",
                "probability": 0.35,
                "evidence": {
                    "surprise": round(surprise, 4),
                    "p99_surprise": round(bundle.markov.p99_surprise, 4),
                },
                "summary": f"Markov transition surprise {surprise:.2f} exceeded p99 threshold {bundle.markov.p99_surprise:.2f}",
            }
        )

    return {
        "trained": True,
        "anomaly_rank": round(anomaly_rank, 6),
        "sequence_surprise": round(surprise, 6),
        "p99_surprise": round(bundle.markov.p99_surprise, 6),
        "ml_anomaly_triggered": ml_triggered,
        "sequence_surprise_triggered": seq_triggered,
        "signals": signals,
    }


class ModelRegistry:
    """Disk-backed registry of per-project ML bundles supporting automatic reload across restarts."""

    def __init__(self, model_dir: str | Path) -> None:
        self.model_dir = Path(model_dir)
        self.model_dir.mkdir(parents=True, exist_ok=True)
        self._cache: dict[str, ProjectMlBundle] = {}
        self.load_all()

    def _bundle_path(self, project_id: str) -> Path:
        safe = "".join(ch if ch.isalnum() or ch in ("-", "_") else "_" for ch in project_id)
        return self.model_dir / f"{safe}.joblib"

    def load_all(self) -> None:
        for file_path in self.model_dir.glob("*.joblib"):
            bundle = joblib.load(file_path)
            if isinstance(bundle, ProjectMlBundle):
                self._cache[bundle.project_id] = bundle

    def train_and_save(self, project_id: str, sessions: list[list[dict[str, Any]]]) -> ProjectMlBundle:
        bundle = train_project_bundle(project_id, sessions)
        joblib.dump(bundle, self._bundle_path(project_id))
        self._cache[project_id] = bundle
        return bundle

    def get(self, project_id: str) -> ProjectMlBundle | None:
        if project_id in self._cache:
            return self._cache[project_id]
        path = self._bundle_path(project_id)
        if path.exists():
            bundle = joblib.load(path)
            if isinstance(bundle, ProjectMlBundle):
                self._cache[project_id] = bundle
                return bundle
        return None

    def loaded_projects(self) -> list[str]:
        return sorted(self._cache.keys())
