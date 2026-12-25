"""AST node definitions and syntax error types for UCADL."""

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional


@dataclass(frozen=True)
class SourceSpan:
    line: int
    column: int

    def to_dict(self) -> Dict[str, int]:
        return {"line": self.line, "column": self.column}


class UCADLSyntaxError(ValueError):
    """Raised when UCADL source contains lexical or grammatical errors."""

    def __init__(self, message: str, line: int = 1, column: int = 1):
        super().__init__(f"Line {line}, Col {column}: {message}")
        self.message = message
        self.line = line
        self.column = column

    def to_dict(self) -> Dict[str, Any]:
        return {
            "error": "UCADLSyntaxError",
            "message": self.message,
            "line": self.line,
            "column": self.column,
        }


@dataclass
class BlockNode:
    """Represents a typed declaration block such as `site blog { ... }`."""

    kind: str
    name: str
    attributes: Dict[str, Any] = field(default_factory=dict)
    children: List["BlockNode"] = field(default_factory=list)
    span: Optional[SourceSpan] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "kind": self.kind,
            "name": self.name,
            "attributes": self.attributes,
            "children": [child.to_dict() for child in self.children],
            "span": self.span.to_dict() if self.span else None,
        }


@dataclass
class DocumentNode:
    """Root AST node for a UCADL specification."""

    root_kind: str
    name: str
    blocks: List[BlockNode] = field(default_factory=list)
    attributes: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "root_kind": self.root_kind,
            "name": self.name,
            "attributes": self.attributes,
            "blocks": [b.to_dict() for b in self.blocks],
        }
