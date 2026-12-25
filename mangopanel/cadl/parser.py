"""Recursive-descent parser for UCADL."""

from typing import Any, Dict, List

from .ast_nodes import BlockNode, DocumentNode, SourceSpan, UCADLSyntaxError
from .lexer import Token, tokenize


class Parser:
    def __init__(self, tokens: List[Token]):
        self.tokens = tokens
        self.pos = 0

    def current(self) -> Token:
        return self.tokens[self.pos]

    def peek(self, offset: int = 1) -> Token:
        idx = self.pos + offset
        if idx < len(self.tokens):
            return self.tokens[idx]
        return self.tokens[-1]

    def expect(self, kind: str, message: str = "") -> Token:
        tok = self.current()
        if tok.kind != kind:
            msg = message or f"Expected {kind}, got {tok.kind} ({tok.value!r})"
            raise UCADLSyntaxError(msg, tok.line, tok.column)
        self.pos += 1
        return tok

    def parse_document(self) -> DocumentNode:
        tok = self.current()
        if tok.kind == "EOF":
            raise UCADLSyntaxError("Empty UCADL specification", tok.line, tok.column)

        # Support `architecture <name> { ... }` or `deploy <name> { ... }`
        if tok.kind == "IDENT" and tok.value in {"architecture", "deploy"} and self.peek(1).kind in {"IDENT", "STRING"} and self.peek(2).kind == "LBRACE":
            root_kind = tok.value
            self.pos += 1
            name_tok = self.current()
            self.pos += 1
            self.expect("LBRACE")
            attrs, children = self._parse_block_body()
            self.expect("RBRACE", "Expected '}' to close top-level block")
            if self.current().kind != "EOF":
                extra = self.current()
                raise UCADLSyntaxError(f"Unexpected trailing token {extra.value!r}", extra.line, extra.column)
            return DocumentNode(root_kind=root_kind, name=name_tok.value, blocks=children, attributes=attrs)

        # Also support bare top-level resource blocks
        attrs, blocks = self._parse_block_body(stop_at_eof=True)
        return DocumentNode(root_kind="architecture", name="default", blocks=blocks, attributes=attrs)

    def _parse_block_body(self, stop_at_eof: bool = False) -> tuple[Dict[str, Any], List[BlockNode]]:
        attributes: Dict[str, Any] = {}
        children: List[BlockNode] = []

        while True:
            tok = self.current()
            if stop_at_eof and tok.kind == "EOF":
                break
            if not stop_at_eof and tok.kind == "RBRACE":
                break
            if tok.kind == "EOF":
                raise UCADLSyntaxError("Unexpected end of input inside block", tok.line, tok.column)

            if tok.kind == "COMMA":
                self.pos += 1
                continue

            if tok.kind not in {"IDENT", "STRING"}:
                raise UCADLSyntaxError(f"Expected attribute or block name, got {tok.kind}", tok.line, tok.column)

            nxt = self.peek(1)
            # Nested declaration block: `<kind> <name> { ... }`
            if nxt.kind in {"IDENT", "STRING"} and self.peek(2).kind == "LBRACE":
                kind_tok = self.current()
                self.pos += 1
                name_tok = self.current()
                self.pos += 1
                self.expect("LBRACE")
                child_attrs, grand_children = self._parse_block_body()
                self.expect("RBRACE", f"Expected '}}' to close {kind_tok.value} {name_tok.value}")
                children.append(
                    BlockNode(
                        kind=kind_tok.value,
                        name=name_tok.value,
                        attributes=child_attrs,
                        children=grand_children,
                        span=SourceSpan(kind_tok.line, kind_tok.column),
                    )
                )
                continue

            # Key-value attribute: `key: value` or `key = value`
            key_tok = self.current()
            self.pos += 1
            if self.current().kind in {"COLON", "EQUALS"}:
                self.pos += 1
            else:
                raise UCADLSyntaxError(
                    f"Expected ':' or '=' after {key_tok.value!r}",
                    self.current().line,
                    self.current().column,
                )
            val = self._parse_value()
            attributes[key_tok.value] = val

        return attributes, children

    def _parse_value(self) -> Any:
        tok = self.current()
        if tok.kind == "STRING":
            self.pos += 1
            return tok.value
        if tok.kind == "NUMBER":
            self.pos += 1
            return float(tok.value) if "." in tok.value else int(tok.value)
        if tok.kind == "IDENT":
            self.pos += 1
            lower = tok.value.lower()
            if lower in {"true", "enabled", "yes"}:
                return True
            if lower in {"false", "disabled", "no"}:
                return False
            return tok.value
        if tok.kind == "LBRACKET":
            return self._parse_list()
        if tok.kind == "LBRACE":
            return self._parse_map()
        raise UCADLSyntaxError(f"Unexpected value token {tok.kind} ({tok.value!r})", tok.line, tok.column)

    def _parse_list(self) -> List[Any]:
        self.expect("LBRACKET")
        items: List[Any] = []
        while self.current().kind != "RBRACKET":
            if self.current().kind == "EOF":
                raise UCADLSyntaxError("Unterminated list '['", self.current().line, self.current().column)
            items.append(self._parse_value())
            if self.current().kind == "COMMA":
                self.pos += 1
        self.expect("RBRACKET")
        return items

    def _parse_map(self) -> Dict[str, Any]:
        self.expect("LBRACE")
        result: Dict[str, Any] = {}
        while self.current().kind != "RBRACE":
            if self.current().kind == "EOF":
                raise UCADLSyntaxError("Unterminated map '{'", self.current().line, self.current().column)
            key_tok = self.current()
            if key_tok.kind not in {"IDENT", "STRING"}:
                raise UCADLSyntaxError(f"Expected map key, got {key_tok.kind}", key_tok.line, key_tok.column)
            self.pos += 1
            if self.current().kind in {"COLON", "EQUALS"}:
                self.pos += 1
            else:
                raise UCADLSyntaxError(
                    f"Expected ':' or '=' after map key {key_tok.value!r}",
                    self.current().line,
                    self.current().column,
                )
            result[key_tok.value] = self._parse_value()
            if self.current().kind == "COMMA":
                self.pos += 1
        self.expect("RBRACE")
        return result


def parse_ucadl(source: str) -> DocumentNode:
    """Tokenize and parse a UCADL specification into a DocumentNode."""
    tokens = tokenize(source)
    return Parser(tokens).parse_document()
