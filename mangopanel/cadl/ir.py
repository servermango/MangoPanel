"""Semantic Intermediate Representation (IR) for UCADL."""

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from .ast_nodes import BlockNode, DocumentNode, SourceSpan

# Canonical semantic kinds aligned with the UCADL RQ1 portability kernel
# and MangoPanel hosting-plane extensions.
CANONICAL_KINDS = {
    "requirement": "PORTABLE_CORE",
    "network": "PORTABLE_CORE",
    "firewall": "PORTABLE_CORE",
    "workload": "PORTABLE_CORE",
    "storage": "PORTABLE_CORE",
    "data_service": "PORTABLE_CORE",
    "endpoint": "PORTABLE_CORE",
    "schedule": "PORTABLE_CORE",
    "dns_zone": "PORTABLE_CORE",
    "plan": "HOSTING_DOMAIN",
    "account": "HOSTING_DOMAIN",
    "site": "HOSTING_DOMAIN",
    "mailbox": "HOSTING_DOMAIN",
    "extension": "PROVIDER_EXTENSION",
}

KIND_ALIASES = {
    "compute": "workload",
    "database": "data_service",
    "cron": "schedule",
    "website": "site",
    "dns": "dns_zone",
    "security_group": "firewall",
    "hosting_plan": "plan",
    "hosting_account": "account",
}

# Reference attributes -> tuple of allowed target canonical kinds.
REFERENCE_TARGET_KINDS = {
    "plan": ("plan",),
    "account": ("account",),
    "network": ("network",),
    "firewall": ("firewall",),
    "target": ("workload", "site"),
    "site": ("site",),
    "storage": ("storage",),
    "database": ("data_service",),
}


@dataclass
class IRNode:
    id: str
    kind: str
    name: str
    portability_tier: str
    attributes: Dict[str, Any] = field(default_factory=dict)
    constraints: Dict[str, Any] = field(default_factory=dict)
    lifecycle: Dict[str, Any] = field(default_factory=dict)
    children: List["IRNode"] = field(default_factory=list)
    span: Optional[SourceSpan] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "kind": self.kind,
            "name": self.name,
            "portability_tier": self.portability_tier,
            "attributes": self.attributes,
            "constraints": self.constraints,
            "lifecycle": self.lifecycle,
            "children": [c.to_dict() for c in self.children],
            "span": self.span.to_dict() if self.span else None,
        }


@dataclass
class IREdge:
    source: str
    target: str
    relation: str

    def to_dict(self) -> Dict[str, str]:
        return {"source": self.source, "target": self.target, "relation": self.relation}


@dataclass
class SemanticIR:
    name: str
    root_kind: str
    nodes: List[IRNode] = field(default_factory=list)
    edges: List[IREdge] = field(default_factory=list)
    requirements: Dict[str, Any] = field(default_factory=dict)
    warnings: List[str] = field(default_factory=list)

    def node_by_id(self, node_id: str) -> Optional[IRNode]:
        for node in self.nodes:
            if node.id == node_id:
                return node
        return None

    def nodes_of_kind(self, kind: str) -> List[IRNode]:
        canonical = KIND_ALIASES.get(kind, kind)
        return [n for n in self.nodes if n.kind == canonical]

    def topological_nodes(self) -> List[IRNode]:
        """Return nodes in dependency-first DAG order (Kahn's algorithm) with cycle detection."""
        rank_order = [
            "requirement",
            "plan",
            "network",
            "firewall",
            "account",
            "storage",
            "workload",
            "site",
            "data_service",
            "endpoint",
            "dns_zone",
            "mailbox",
            "schedule",
            "extension",
        ]
        rank_map = {k: idx for idx, k in enumerate(rank_order)}
        node_map = {n.id: n for n in self.nodes}
        # edge.source depends on edge.target -> edge.target must precede edge.source
        indegree: Dict[str, int] = {n.id: 0 for n in self.nodes}
        dependents: Dict[str, List[str]] = {n.id: [] for n in self.nodes}
        seen_pairs = set()
        for e in self.edges:
            if e.source in node_map and e.target in node_map and e.source != e.target:
                pair = (e.target, e.source)
                if pair not in seen_pairs:
                    seen_pairs.add(pair)
                    dependents[e.target].append(e.source)
                    indegree[e.source] += 1

        ready = sorted(
            [nid for nid, deg in indegree.items() if deg == 0],
            key=lambda nid: (rank_map.get(node_map[nid].kind, 99), node_map[nid].name),
        )
        ordered: List[IRNode] = []
        while ready:
            curr_id = ready.pop(0)
            ordered.append(node_map[curr_id])
            for dep_id in dependents[curr_id]:
                indegree[dep_id] -= 1
                if indegree[dep_id] == 0:
                    ready.append(dep_id)
            ready.sort(key=lambda nid: (rank_map.get(node_map[nid].kind, 99), node_map[nid].name))

        if len(ordered) < len(self.nodes):
            cycle_ids = sorted(nid for nid, deg in indegree.items() if deg > 0)
            raise ValueError(f"Cyclic dependency detected in SemanticIR among nodes: {', '.join(cycle_ids)}")
        return ordered

    def to_dict(self) -> Dict[str, Any]:
        return {
            "name": self.name,
            "root_kind": self.root_kind,
            "node_count": len(self.nodes),
            "edge_count": len(self.edges),
            "nodes": [n.to_dict() for n in self.nodes],
            "edges": [e.to_dict() for e in self.edges],
            "requirements": self.requirements,
            "warnings": self.warnings,
        }


def _block_to_ir_node(block: BlockNode) -> IRNode:
    canonical_kind = KIND_ALIASES.get(block.kind, block.kind)
    tier = CANONICAL_KINDS.get(canonical_kind, "PROVIDER_EXTENSION")
    node_id = f"{canonical_kind}.{block.name}"

    constraints: Dict[str, Any] = {}
    attrs: Dict[str, Any] = {}
    for k, v in block.attributes.items():
        if k in {"availability", "max_latency_ms", "cost_class", "compliance", "sla"} or canonical_kind == "requirement":
            constraints[k] = v
        else:
            attrs[k] = v

    lifecycle = {
        "strategy": "create_or_update",
        "idempotent": True,
        "stateful": canonical_kind in {"account", "storage", "data_service", "site", "mailbox", "dns_zone"},
    }

    children = [_block_to_ir_node(ch) for ch in block.children]
    return IRNode(
        id=node_id,
        kind=canonical_kind,
        name=block.name,
        portability_tier=tier,
        attributes=attrs,
        constraints=constraints,
        lifecycle=lifecycle,
        children=children,
        span=block.span,
    )


def build_semantic_ir(doc: DocumentNode) -> SemanticIR:
    """Lower a parsed DocumentNode into a validated SemanticIR graph."""
    ir = SemanticIR(name=doc.name, root_kind=doc.root_kind)
    name_index: Dict[str, List[IRNode]] = {}

    for block in doc.blocks:
        node = _block_to_ir_node(block)
        ir.nodes.append(node)
        name_index.setdefault(node.name, []).append(node)
        if node.kind == "requirement":
            ir.requirements[node.name] = dict(node.constraints)

    # Build dependency edges by resolving typed symbolic references without cross-kind guessing
    id_set = {n.id for n in ir.nodes}
    for node in ir.nodes:
        for attr_key, allowed_kinds in REFERENCE_TARGET_KINDS.items():
            ref_val = node.attributes.get(attr_key)
            if not isinstance(ref_val, str) or not ref_val.strip():
                continue
            matched_id = None
            for tkind in allowed_kinds:
                cand = f"{tkind}.{ref_val}"
                if cand in id_set:
                    matched_id = cand
                    break
            if matched_id:
                ir.edges.append(IREdge(source=node.id, target=matched_id, relation=f"uses_{attr_key}"))
            elif ref_val in name_index:
                found_kinds = ", ".join(n.id for n in name_index[ref_val])
                ir.warnings.append(
                    f"Node '{node.id}' references {attr_key}='{ref_val}', expecting kind {allowed_kinds}, found incompatible node(s): {found_kinds}."
                )
            else:
                ir.warnings.append(
                    f"Node '{node.id}' references {attr_key}='{ref_val}', which is not declared in this UCADL document (will resolve against existing platform state during migration)."
                )

        if node.kind == "extension":
            ir.warnings.append(
                f"Extension block '{node.name}' introduces provider-specific semantics and reduces portability."
            )

    return ir
