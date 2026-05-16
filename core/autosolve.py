from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

from specter.core.engine import SpecterEngine
from specter.core.models import ScanReport
from specter.core.tooling import run_tool
from specter.extractors.archives import extract_archive
from specter.extractors.carver import carve_known_blobs
from specter.extractors.pcap_http import extract_http_objects
from specter.utils.files import ensure_dir


@dataclass
class AutoSolveNode:
    target: str
    report: dict
    derived: list[str] = field(default_factory=list)


@dataclass
class AutoSolveReport:
    root: str
    nodes: list[AutoSolveNode] = field(default_factory=list)
    interesting: list[dict] = field(default_factory=list)
    hints: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "root": self.root,
            "nodes": [
                {
                    "target": node.target,
                    "report": node.report,
                    "derived": node.derived,
                }
                for node in self.nodes
            ],
            "interesting": self.interesting,
            "hints": self.hints,
        }


class AutoSolver:
    def __init__(self) -> None:
        self.engine = SpecterEngine()

    def run(self, target: str | Path, out_dir: str | Path, max_depth: int = 2, with_external: bool = True) -> AutoSolveReport:
        root = Path(target).expanduser().resolve()
        out = ensure_dir(out_dir)
        result = AutoSolveReport(root=str(root))
        seen: set[Path] = set()
        self._walk(root, out, result, seen, depth=0, max_depth=max_depth, with_external=with_external)
        result.interesting.sort(key=lambda row: row["score"], reverse=True)
        return result

    def _walk(
        self,
        target: Path,
        out_dir: Path,
        result: AutoSolveReport,
        seen: set[Path],
        depth: int,
        max_depth: int,
        with_external: bool,
    ) -> None:
        if target in seen or depth > max_depth or not target.is_file():
            return
        seen.add(target)

        report = self.engine.scan(target, with_external=with_external)
        node = AutoSolveNode(target=str(target), report=report.to_dict())
        result.nodes.append(node)
        self._collect_interesting(report, result, depth)

        if depth == max_depth:
            return

        branch_dir = ensure_dir(out_dir / f"depth_{depth}" / target.stem)
        derived: list[str] = []

        try:
            archive_outputs = extract_archive(target, branch_dir / "archive")
            derived.extend(archive_outputs)
        except Exception:
            pass

        try:
            carve_outputs = carve_known_blobs(target, branch_dir / "carved")
            derived.extend(carve_outputs)
        except Exception:
            pass

        try:
            http_outputs = extract_http_objects(target, branch_dir / "http")
            derived.extend(http_outputs)
        except Exception:
            pass

        hints = self._collect_hints(report)
        for hint in hints:
            if hint not in result.hints:
                result.hints.append(hint)
        if hints:
            try:
                steg_outputs = self._try_steghide_extract(target, branch_dir / "steghide", hints[:8])
                derived.extend(steg_outputs)
            except Exception:
                pass

        unique_derived = []
        seen_paths = set()
        for item in derived:
            if item not in seen_paths:
                unique_derived.append(item)
                seen_paths.add(item)
        node.derived = unique_derived

        for artefact in unique_derived:
            self._walk(Path(artefact), out_dir, result, seen, depth + 1, max_depth, with_external)

    def _collect_interesting(self, report: ScanReport, result: AutoSolveReport, depth: int) -> None:
        for row in report.findings:
            score = 0
            if row.severity == "high":
                score += 4
            elif row.severity == "medium":
                score += 2
            if any(token in row.title.lower() for token in ("flag", "morse", "encoded", "interesting", "suspicious", "zsteg")):
                score += 2
            if row.category in {"steg", "pdf", "disk", "network", "encoding", "crypto", "text-steg"}:
                score += 1
            if score:
                result.interesting.append(
                    {
                        "target": str(report.target),
                        "depth": depth,
                        "category": row.category,
                        "title": row.title,
                        "severity": row.severity,
                        "details": row.details,
                        "score": score,
                    }
                )

    def _collect_hints(self, report: ScanReport) -> list[str]:
        hints: list[str] = []
        for row in report.findings:
            text = str(row.details).replace("\n", " ")
            for token in text.split():
                cleaned = token.strip(".,:;()[]{}<>\"'")
                if 4 <= len(cleaned) <= 32 and cleaned.isascii() and any(ch.isalpha() for ch in cleaned):
                    hints.append(cleaned)
        deduped = []
        seen = set()
        for hint in hints:
            lowered = hint.lower()
            if lowered not in seen:
                seen.add(lowered)
                deduped.append(hint)
        return deduped[:30]

    def _try_steghide_extract(self, target: Path, out_dir: Path, hints: list[str]) -> list[str]:
        out_dir.mkdir(parents=True, exist_ok=True)
        artefacts: list[str] = []
        for hint in hints:
            output_path = out_dir / f"{target.stem}_{hint}.out"
            result = run_tool(
                [
                    "steghide",
                    "extract",
                    "-sf",
                    str(target),
                    "-p",
                    hint,
                    "-xf",
                    str(output_path),
                    "-f",
                ],
                timeout=20,
            )
            if result["ok"] and output_path.exists():
                artefacts.append(str(output_path))
        return artefacts
