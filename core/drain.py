"""LogSentry — Pure-Python Drain log template mining engine.

Implements a fixed-depth prefix-tree Drain parser with compiled regex
pre-masking and unique-message deduplication for high-throughput
offline (Air-Gapped) log normalization.
"""

from __future__ import annotations

import re
from collections.abc import Sequence
from dataclasses import dataclass

# ---------------------------------------------------------------------------
# Pre-masking regexes (ordered from most specific to most general)
# ---------------------------------------------------------------------------

_RE_ISO_TS = re.compile(
    r"\b\d{4}[-/]\d{2}[-/]\d{2}[T\s]\d{2}:\d{2}:\d{2}"
    r"(?:[.,]\d+)?(?:Z|[+-]\d{2}:?\d{2})?\b"
)
_RE_WEB_TS = re.compile(
    r"\b(?:\d{1,2}/[A-Z][a-z]{2}/\d{4}:\d{2}:\d{2}:\d{2}(?:\s*[+-]\d{4})?"
    r"|(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\b"
)
_RE_TIME_ONLY = re.compile(r"\b\d{2}:\d{2}:\d{2}(?:[.,]\d+)?\b")
_RE_UUID = re.compile(
    r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-"
    r"[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b"
)
_RE_IPV4 = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}(?::\d{1,5})?\b")
_RE_QUERY_PARAM = re.compile(r"([?&][A-Za-z0-9_.-]+=)[^&\s\"']+")
_RE_HEX = re.compile(
    r"\b(?:0x[0-9a-fA-F]+"
    r"|(?:txn|req|trace|span|sess|tok)_[0-9a-fA-F]{3,}"
    r"|(?=[0-9a-fA-F]*\d)(?=[0-9a-fA-F]*[a-fA-F])[0-9a-fA-F]{8,})\b",
    re.IGNORECASE,
)
_RE_NUM = re.compile(
    r"(?<![A-Za-z0-9_<])\$?[-+]?\d+(?:\.\d+)?"
    r"(?:ms|msec|us|ns|s|sec|m|h|kb|mb|gb|b|%)?\b(?![A-Za-z>])",
    re.IGNORECASE,
)

_MASK_MARKERS: tuple[str, ...] = ("<IP>", "<UUID>", "<TS>", "<HEX>", "<NUM>", "<*>")


@dataclass(frozen=True)
class LogTemplate:
    """Immutable summary of a discovered log template cluster."""

    template_id: str
    pattern: str
    count: int


class _DrainCluster:
    """Mutable internal template cluster stored at Drain leaf nodes."""

    __slots__ = ("cluster_id", "count", "pattern", "template_id", "tokens")

    def __init__(
        self,
        cluster_id: int,
        tokens: list[str],
        count: int = 1,
    ) -> None:
        self.cluster_id = cluster_id
        self.template_id = f"TPL-{cluster_id:04d}"
        self.tokens = tokens
        self.pattern = " ".join(tokens)
        self.count = count


class _DrainNode:
    """Internal node in the fixed-depth Drain prefix tree."""

    __slots__ = ("children", "clusters")

    def __init__(self) -> None:
        self.children: dict[str, _DrainNode] = {}
        self.clusters: list[_DrainCluster] = []


def _premask_message(message: str) -> str:
    """Replace variable identifiers, addresses, timestamps, and numbers with masks."""
    text = _RE_ISO_TS.sub("<TS>", message)
    text = _RE_WEB_TS.sub("<TS>", text)
    text = _RE_TIME_ONLY.sub("<TS>", text)
    text = _RE_UUID.sub("<UUID>", text)
    text = _RE_IPV4.sub("<IP>", text)
    text = _RE_QUERY_PARAM.sub(r"\1<*>", text)
    text = _RE_HEX.sub("<HEX>", text)
    text = _RE_NUM.sub("<NUM>", text)
    return text


def _is_variable_token(token: str) -> bool:
    """Return True if *token* contains a pre-masked placeholder or digit."""
    if any(marker in token for marker in _MASK_MARKERS):
        return True
    return any(ch.isdigit() for ch in token)


class DrainParser:
    """Fixed-depth prefix-tree Drain log template miner."""

    def __init__(
        self,
        depth: int = 4,
        sim_threshold: float = 0.5,
        max_children: int = 100,
        max_clusters: int = 2000,
    ) -> None:
        if depth < 3:
            raise ValueError("depth must be >= 3")
        if not 0.0 <= sim_threshold <= 1.0:
            raise ValueError("sim_threshold must be between 0.0 and 1.0")
        if max_children < 1:
            raise ValueError("max_children must be >= 1")
        if max_clusters < 1:
            raise ValueError("max_clusters must be >= 1")

        self.depth = depth
        self.sim_threshold = sim_threshold
        self.max_children = max_children
        self.max_clusters = max_clusters

        self._length_roots: dict[int, _DrainNode] = {}
        self._clusters: list[_DrainCluster] = []
        self._empty_cluster: _DrainCluster | None = None

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def add_message(self, message: str) -> tuple[str, str]:
        """Ingest a single log message and return ``(template_id, pattern)``."""
        cluster = self._ingest_one(message, weight=1)
        return cluster.template_id, cluster.pattern

    def extract_templates(
        self, messages: Sequence[str]
    ) -> tuple[list[str], list[str]]:
        """Extract ``(template_ids, patterns)`` for *messages* via unique deduplication."""
        if not messages:
            return [], []

        norm_messages = [m if isinstance(m, str) else str(m) for m in messages]
        unique_counts: dict[str, int] = {}
        for msg in norm_messages:
            unique_counts[msg] = unique_counts.get(msg, 0) + 1

        cluster_by_msg: dict[str, _DrainCluster] = {}
        for unique_msg, cnt in unique_counts.items():
            cluster_by_msg[unique_msg] = self._ingest_one(unique_msg, weight=cnt)

        # Read converged patterns after all unique messages have been merged
        id_by_msg = {msg: cl.template_id for msg, cl in cluster_by_msg.items()}
        pat_by_msg = {msg: cl.pattern for msg, cl in cluster_by_msg.items()}

        return (
            [id_by_msg[msg] for msg in norm_messages],
            [pat_by_msg[msg] for msg in norm_messages],
        )

    def get_templates(self, top_n: int | None = None) -> list[LogTemplate]:
        """Return discovered templates sorted by ``count DESC, template_id ASC``."""
        templates = [
            LogTemplate(
                template_id=cluster.template_id,
                pattern=cluster.pattern,
                count=cluster.count,
            )
            for cluster in self._clusters
        ]
        templates.sort(key=lambda item: (-item.count, item.template_id))
        if top_n is not None:
            return templates[: max(0, top_n)]
        return templates

    # ------------------------------------------------------------------
    # Internal tree traversal & clustering
    # ------------------------------------------------------------------

    def _ingest_one(self, message: str, *, weight: int = 1) -> _DrainCluster:
        raw = message.strip() if isinstance(message, str) else str(message).strip()
        if not raw:
            return self._handle_empty(weight)

        masked = _premask_message(raw)
        tokens = masked.split()
        if not tokens:
            return self._handle_empty(weight)

        leaf = self._traverse_to_leaf(tokens)
        best_cluster, best_sim = self._find_best_cluster(leaf.clusters, tokens)

        if best_cluster is not None and best_sim >= self.sim_threshold:
            self._merge_into_cluster(best_cluster, tokens, weight)
            return best_cluster

        if len(self._clusters) < self.max_clusters:
            new_cluster = _DrainCluster(
                cluster_id=len(self._clusters) + 1,
                tokens=list(tokens),
                count=weight,
            )
            leaf.clusters.append(new_cluster)
            self._clusters.append(new_cluster)
            return new_cluster

        # max_clusters capacity reached: merge into closest leaf cluster or tail cluster
        if best_cluster is not None:
            self._merge_into_cluster(best_cluster, tokens, weight)
            return best_cluster

        fallback = self._clusters[-1]
        if len(fallback.tokens) == len(tokens):
            self._merge_into_cluster(fallback, tokens, weight)
        else:
            fallback.tokens = ["<*>"]
            fallback.pattern = "<*>"
            fallback.count += weight
        return fallback

    def _handle_empty(self, weight: int) -> _DrainCluster:
        if self._empty_cluster is not None:
            self._empty_cluster.count += weight
            return self._empty_cluster

        if len(self._clusters) < self.max_clusters:
            cluster = _DrainCluster(
                cluster_id=len(self._clusters) + 1,
                tokens=[],
                count=weight,
            )
            self._clusters.append(cluster)
            self._empty_cluster = cluster
            return cluster

        fallback = self._clusters[-1]
        fallback.count += weight
        return fallback

    def _traverse_to_leaf(self, tokens: list[str]) -> _DrainNode:
        n_tokens = len(tokens)
        node = self._length_roots.get(n_tokens)
        if node is None:
            node = _DrainNode()
            self._length_roots[n_tokens] = node

        prefix_depth = min(n_tokens, max(0, self.depth - 2))
        for idx in range(prefix_depth):
            tok = tokens[idx]
            key = "<*>" if _is_variable_token(tok) else tok
            child = node.children.get(key)
            if child is not None:
                node = child
            elif len(node.children) < self.max_children:
                child = _DrainNode()
                node.children[key] = child
                node = child
            else:
                wildcard = node.children.get("<*>")
                if wildcard is None:
                    wildcard = _DrainNode()
                    node.children["<*>"] = wildcard
                node = wildcard

        return node

    @staticmethod
    def _find_best_cluster(
        clusters: list[_DrainCluster],
        tokens: list[str],
    ) -> tuple[_DrainCluster | None, float]:
        best_cluster: _DrainCluster | None = None
        best_sim = -1.0
        n_tokens = len(tokens)

        for cluster in clusters:
            if len(cluster.tokens) != n_tokens:
                continue
            matches = sum(
                1
                for c_tok, m_tok in zip(cluster.tokens, tokens, strict=True)
                if c_tok == m_tok or c_tok == "<*>"
            )
            sim = matches / n_tokens
            if sim > best_sim:
                best_sim = sim
                best_cluster = cluster

        return best_cluster, best_sim

    @staticmethod
    def _merge_into_cluster(
        cluster: _DrainCluster,
        tokens: list[str],
        weight: int,
    ) -> None:
        changed = False
        for idx, (c_tok, m_tok) in enumerate(
            zip(cluster.tokens, tokens, strict=True)
        ):
            if c_tok != m_tok and c_tok != "<*>":
                cluster.tokens[idx] = "<*>"
                changed = True
        if changed:
            cluster.pattern = " ".join(cluster.tokens)
        cluster.count += weight


def extract_log_templates(
    messages: Sequence[str],
    *,
    depth: int = 4,
    sim_threshold: float = 0.5,
    max_children: int = 100,
    max_clusters: int = 2000,
    top_n: int | None = None,
) -> tuple[list[str], list[str], list[LogTemplate]]:
    """Extract per-message ``(template_ids, patterns)`` and sorted ``LogTemplate`` list."""
    parser = DrainParser(
        depth=depth,
        sim_threshold=sim_threshold,
        max_children=max_children,
        max_clusters=max_clusters,
    )
    template_ids, patterns = parser.extract_templates(messages)
    return template_ids, patterns, parser.get_templates(top_n=top_n)
