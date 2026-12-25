"""Unified Cloud Architecture Definition Language (UCADL) compiler & MangoPanel migrator."""

from .ast_nodes import BlockNode, DocumentNode, SourceSpan, UCADLSyntaxError
from .capabilities import CAPABILITY_MATRIX, FIDELITY_WEIGHTS, evaluate_capabilities
from .compiler import SUPPORTED_TARGETS, compile_ucadl
from .extractor import export_mangopanel_to_ucadl
from .ir import SemanticIR, build_semantic_ir
from .migrator import detect_drift, migrate_ucadl_to_mangopanel
from .parser import parse_ucadl

__all__ = [
    "BlockNode",
    "CAPABILITY_MATRIX",
    "DocumentNode",
    "FIDELITY_WEIGHTS",
    "SUPPORTED_TARGETS",
    "SemanticIR",
    "SourceSpan",
    "UCADLSyntaxError",
    "build_semantic_ir",
    "compile_ucadl",
    "detect_drift",
    "evaluate_capabilities",
    "export_mangopanel_to_ucadl",
    "migrate_ucadl_to_mangopanel",
    "parse_ucadl",
]
