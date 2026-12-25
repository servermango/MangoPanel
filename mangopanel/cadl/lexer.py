"""Lexer for the Unified Cloud Architecture Definition Language (UCADL)."""

from dataclasses import dataclass
from typing import List

from .ast_nodes import UCADLSyntaxError


@dataclass(frozen=True)
class Token:
    kind: str  # IDENT, STRING, NUMBER, LBRACE, RBRACE, LBRACKET, RBRACKET, COLON, EQUALS, COMMA, EOF
    value: str
    line: int
    column: int


def tokenize(source: str) -> List[Token]:
    tokens: List[Token] = []
    i = 0
    n = len(source)
    line = 1
    col = 1

    def advance(count: int = 1) -> None:
        nonlocal i, line, col
        for _ in range(count):
            if i < n:
                if source[i] == "\n":
                    line += 1
                    col = 1
                else:
                    col += 1
                i += 1

    while i < n:
        ch = source[i]

        # Whitespace
        if ch in " \t\r\n":
            advance()
            continue

        # Line comments (# or //)
        if ch == "#" or (ch == "/" and i + 1 < n and source[i + 1] == "/"):
            while i < n and source[i] != "\n":
                advance()
            continue

        # Block comments /* ... */
        if ch == "/" and i + 1 < n and source[i + 1] == "*":
            start_line, start_col = line, col
            advance(2)
            closed = False
            while i < n:
                if source[i] == "*" and i + 1 < n and source[i + 1] == "/":
                    advance(2)
                    closed = True
                    break
                advance()
            if not closed:
                raise UCADLSyntaxError("Unterminated block comment", start_line, start_col)
            continue

        # Single-character punctuation
        punct_map = {
            "{": "LBRACE",
            "}": "RBRACE",
            "[": "LBRACKET",
            "]": "RBRACKET",
            ":": "COLON",
            "=": "EQUALS",
            ",": "COMMA",
        }
        if ch in punct_map:
            tokens.append(Token(punct_map[ch], ch, line, col))
            advance()
            continue

        # Quoted strings
        if ch in ('"', "'"):
            quote = ch
            start_line, start_col = line, col
            advance()
            chars: List[str] = []
            closed = False
            while i < n:
                c = source[i]
                if c == "\\":
                    advance()
                    if i >= n:
                        raise UCADLSyntaxError("Unterminated escape in string", start_line, start_col)
                    esc = source[i]
                    esc_map = {"n": "\n", "t": "\t", "r": "\r", "\\": "\\", '"': '"', "'": "'"}
                    chars.append(esc_map.get(esc, esc))
                    advance()
                    continue
                if c == quote:
                    advance()
                    closed = True
                    break
                chars.append(c)
                advance()
            if not closed:
                raise UCADLSyntaxError("Unterminated string literal", start_line, start_col)
            tokens.append(Token("STRING", "".join(chars), start_line, start_col))
            continue

        # Numbers (including negative and decimals)
        if ch.isdigit() or (ch == "-" and i + 1 < n and source[i + 1].isdigit()):
            start_line, start_col = line, col
            num_chars = [ch]
            advance()
            has_dot = False
            while i < n:
                c = source[i]
                if c.isdigit():
                    num_chars.append(c)
                    advance()
                elif c == "." and not has_dot:
                    has_dot = True
                    num_chars.append(c)
                    advance()
                else:
                    break
            tokens.append(Token("NUMBER", "".join(num_chars), start_line, start_col))
            continue

        # Identifiers / unquoted keywords / dotted or dashed names (e.g. app.example.com, us-east-1)
        if ch.isalpha() or ch in ("_", "/"):
            start_line, start_col = line, col
            ident_chars = [ch]
            advance()
            while i < n and (source[i].isalnum() or source[i] in ("_", "-", ".", "/")):
                ident_chars.append(source[i])
                advance()
            tokens.append(Token("IDENT", "".join(ident_chars), start_line, start_col))
            continue

        raise UCADLSyntaxError(f"Unexpected character {ch!r}", line, col)

    tokens.append(Token("EOF", "", line, col))
    return tokens
