from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path


@dataclass(frozen=True, order=True)
class Coord:
    ecosystem: str
    name: str
    version: str


@dataclass(frozen=True)
class Node:
    label: str
    coord: Coord | None = None


@dataclass
class Graph:
    project: str
    ecosystem: str
    entry: Path
    basis: str
    nodes: dict[str, Node] = field(default_factory=dict, init=False)
    edges: dict[str, set[str]] = field(default_factory=dict, init=False)
    files: set[Path] = field(default_factory=set, init=False)
    skipped: list[dict] = field(default_factory=list, init=False)
    unavailable: list[dict] = field(default_factory=list, init=False)
    errors: list[str] = field(default_factory=list, init=False)
    environment: dict = field(default_factory=dict, init=False)

    def __post_init__(self):
        self.files.add(self.entry)
        self.node('', self.project)

    def node(self, key: str, label: str, coord: Coord | None = None):
        self.nodes[key] = Node(label, coord)

    def edge(self, parent: str, child: str):
        self.edges.setdefault(parent, set()).add(child)

    def skip(
        self,
        reason: str,
        *,
        file: str = '',
        line: int | None = None,
        package: str = '',
        incomplete: bool = True,
    ):
        icon = '⚠️' if incomplete else 'ℹ️'
        self.skipped.append(
            dict(
                project=self.project,
                file=str(file),
                line=line,
                package=package,
                reason=f'{icon}  {reason}',
                incomplete=incomplete,
            )
        )

    def error(self, message: str, *, warning: bool = False):
        icon = '⚠️' if warning else '❌'
        self.errors.append(f'{icon}  {message}')
