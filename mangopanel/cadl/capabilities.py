"""Provider capability mapping and semantic portability evaluation (RQ3 & RQ5)."""

from dataclasses import dataclass, field
from typing import Any, Dict, List

from .ir import IRNode, SemanticIR

FIDELITY_WEIGHTS = {
    "EXACT": 1.0,
    "COMPOSED": 0.85,
    "PARTIAL": 0.65,
    "DEGRADED": 0.40,
    "PROVIDER_SPECIFIC": 0.25,
    "UNSUPPORTED": 0.0,
}

# Mapping matrix: target_backend -> ir_kind -> (fidelity, target_resource, notes)
CAPABILITY_MATRIX: Dict[str, Dict[str, tuple[str, str, str]]] = {
    "mangopanel": {
        "plan": ("EXACT", "mangopanel.plans", "Direct 1:1 mapping to MangoPanel hosting plan quotas and limits."),
        "account": ("EXACT", "mangopanel.hosting_accounts", "Direct 1:1 mapping to isolated per-account container stack."),
        "site": ("EXACT", "mangopanel.websites", "Direct 1:1 mapping to OpenLiteSpeed vhost, PHP workers, SSL, and cache policy."),
        "storage": ("EXACT", "mangopanel.storage_quota", "Maps directly to account storage_mb/inode_limit and backup retention."),
        "data_service": ("EXACT", "mangopanel.databases", "Maps directly to per-account MariaDB/PostgreSQL database provisioning."),
        "mailbox": ("EXACT", "mangopanel.mailboxes", "Maps directly to MangoPanel mail domain and mailbox quota."),
        "dns_zone": ("EXACT", "mangopanel.dns_zones", "Maps directly to MangoPanel DNS zone and records (PowerDNS/Cloudflare)."),
        "schedule": ("EXACT", "mangopanel.cron_jobs", "Maps directly to account-isolated cron_jobs."),
        "workload": ("COMPOSED", "mangopanel.account_stack", "Composed via account + website + OpenLiteSpeed/Docker stack."),
        "network": ("PARTIAL", "mangopanel.network_isolation", "Mapped to per-account Docker bridge and DNS policy; custom VPC CIDRs are abstracted."),
        "firewall": ("PARTIAL", "mangopanel.ip_rules", "Mapped to MangoPanel Caddy ip_rules and ModSecurity WAF."),
        "endpoint": ("COMPOSED", "mangopanel.vhost_ssl_route", "Composed via website domain, Caddy/OLS reverse proxy, and ACME SSL."),
        "requirement": ("PARTIAL", "mangopanel.sla_annotations", "Recorded as metadata/alerts; hard multi-region SLA routing is outside single-node scope."),
        "extension": ("PROVIDER_SPECIFIC", "mangopanel.extension", "Provider-specific extension evaluated only when provider == 'mangopanel'."),
    },
    "docker_compose": {
        "workload": ("EXACT", "docker_compose.service", "Direct mapping to Docker Compose service with image, replicas/limits, and networks."),
        "data_service": ("EXACT", "docker_compose.service(db)", "Direct mapping to containerized database service with persistent volume."),
        "storage": ("EXACT", "docker_compose.volume", "Maps to named Docker volume or bind mount."),
        "network": ("EXACT", "docker_compose.network", "Maps to Docker Compose bridge network."),
        "firewall": ("DEGRADED", "docker_compose.port_binding", "Degraded to localhost vs public port bindings; host firewall rules are external."),
        "site": ("COMPOSED", "docker_compose.web_service", "Composed as OpenLiteSpeed/Nginx container + volume mount."),
        "endpoint": ("PARTIAL", "docker_compose.ports", "Exposed via host port mapping; managed TLS requires reverse proxy."),
        "schedule": ("COMPOSED", "docker_compose.cron_sidecar", "Composed as a cron sidecar container."),
        "plan": ("DEGRADED", "docker_compose.deploy_limits", "Degraded to CPU/memory deploy limits; multi-tenant billing quotas are not native."),
        "account": ("COMPOSED", "docker_compose.project_namespace", "Composed via isolated Compose project namespace."),
        "dns_zone": ("UNSUPPORTED", "none", "Docker Compose has no authoritative DNS zone resource."),
        "mailbox": ("COMPOSED", "docker_compose.mailserver", "Composed via docker-mailserver container if enabled."),
        "requirement": ("UNSUPPORTED", "none", "SLO/availability requirements are not enforced by Docker Compose."),
        "extension": ("PROVIDER_SPECIFIC", "x-extension", "Emitted as Docker Compose x- extension metadata."),
    },
    "terraform_aws": {
        "network": ("EXACT", "aws_vpc + aws_subnet", "Direct mapping to AWS VPC and public/private subnets."),
        "firewall": ("EXACT", "aws_security_group", "Direct mapping to AWS Security Group ingress/egress rules."),
        "workload": ("EXACT", "aws_ecs_service / aws_instance", "Direct mapping to ECS Fargate service or EC2 compute."),
        "storage": ("EXACT", "aws_s3_bucket / aws_ebs_volume", "Direct mapping to S3 object storage or EBS block volume."),
        "data_service": ("EXACT", "aws_db_instance", "Direct mapping to Amazon RDS managed database."),
        "endpoint": ("EXACT", "aws_lb + aws_lb_listener", "Direct mapping to Application Load Balancer with ACM TLS."),
        "dns_zone": ("EXACT", "aws_route53_zone + aws_route53_record", "Direct mapping to Route 53 hosted zone and records."),
        "schedule": ("COMPOSED", "aws_cloudwatch_event_rule", "Composed via EventBridge scheduled rule."),
        "site": ("COMPOSED", "aws_s3_bucket / aws_ecs_service + aws_lb", "Composed from compute/S3 + ALB + Route53."),
        "plan": ("DEGRADED", "terraform.locals(quota_tier)", "Degraded to Terraform variable/tag tier; AWS has no native hosting-plan object."),
        "account": ("PARTIAL", "aws_iam_role + aws_organizations_account", "Partially mapped to IAM isolation boundary."),
        "mailbox": ("DEGRADED", "aws_ses_domain_identity", "Degraded to Amazon SES identity; full IMAP/POP3 mailboxes require WorkMail."),
        "requirement": ("PARTIAL", "aws_cloudwatch_metric_alarm", "Partially mapped to CloudWatch alarms and Multi-AZ flags."),
        "extension": ("PROVIDER_SPECIFIC", "terraform.provider_block", "Non-portable provider-specific Terraform resource."),
    },
    "kubernetes": {
        "workload": ("EXACT", "apps/v1.Deployment", "Direct mapping to Kubernetes Deployment with resource requests/limits."),
        "storage": ("EXACT", "v1.PersistentVolumeClaim", "Direct mapping to PersistentVolumeClaim."),
        "endpoint": ("EXACT", "networking.k8s.io/v1.Ingress + v1.Service", "Direct mapping to Kubernetes Service and Ingress."),
        "schedule": ("EXACT", "batch/v1.CronJob", "Direct mapping to Kubernetes CronJob."),
        "network": ("PARTIAL", "networking.k8s.io/v1.NetworkPolicy", "Mapped to NetworkPolicy; L3 VPC provisioning is external."),
        "firewall": ("EXACT", "networking.k8s.io/v1.NetworkPolicy", "Direct mapping to Kubernetes NetworkPolicy ingress/egress rules."),
        "data_service": ("COMPOSED", "apps/v1.StatefulSet + v1.Service", "Composed as StatefulSet + headless Service + PVC."),
        "site": ("COMPOSED", "Deployment + Service + Ingress", "Composed from web Deployment, Service, and TLS Ingress."),
        "account": ("PARTIAL", "v1.Namespace + v1.ResourceQuota", "Mapped to isolated Kubernetes Namespace with ResourceQuota."),
        "plan": ("PARTIAL", "v1.ResourceQuota + v1.LimitRange", "Mapped to Namespace ResourceQuota and LimitRange."),
        "dns_zone": ("DEGRADED", "external-dns.annotations", "Degraded to ExternalDNS annotations; requires cluster controller."),
        "mailbox": ("UNSUPPORTED", "none", "Kubernetes has no native mailbox primitive."),
        "requirement": ("PARTIAL", "autoscaling/v2.HorizontalPodAutoscaler", "Partially mapped to HPA and PodDisruptionBudget."),
        "extension": ("PROVIDER_SPECIFIC", "k8s.annotations", "Emitted as custom Kubernetes annotations."),
    },
}


@dataclass
class CapabilityDiagnostic:
    node_id: str
    kind: str
    fidelity: str
    weight: float
    target_resource: str
    message: str

    def to_dict(self) -> Dict[str, Any]:
        return {
            "node_id": self.node_id,
            "kind": self.kind,
            "fidelity": self.fidelity,
            "weight": self.weight,
            "target_resource": self.target_resource,
            "message": self.message,
        }


@dataclass
class EvaluationReport:
    target: str
    portability_score: float
    semantic_fidelity_score: float
    expressiveness_coverage: float
    total_nodes: int
    counts_by_fidelity: Dict[str, int] = field(default_factory=dict)
    diagnostics: List[CapabilityDiagnostic] = field(default_factory=list)
    constraint_checks: List[Dict[str, str]] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "target": self.target,
            "portability_score": round(self.portability_score, 2),
            "semantic_fidelity_score": round(self.semantic_fidelity_score, 2),
            "expressiveness_coverage": round(self.expressiveness_coverage, 2),
            "total_nodes": self.total_nodes,
            "counts_by_fidelity": self.counts_by_fidelity,
            "diagnostics": [d.to_dict() for d in self.diagnostics],
            "constraint_checks": self.constraint_checks,
        }


def _evaluate_mandatory_constraints(ir: SemanticIR, target: str) -> List[Dict[str, str]]:
    checks: List[Dict[str, str]] = []
    for req_name, cdict in ir.requirements.items():
        for ckey, cval in cdict.items():
            if target == "docker_compose":
                checks.append({
                    "node_id": f"requirement.{req_name}",
                    "constraint": f"{ckey}={cval}",
                    "status": "FAIL",
                    "detail": "Docker Compose has no native SLA/availability enforcement.",
                })
            else:
                checks.append({
                    "node_id": f"requirement.{req_name}",
                    "constraint": f"{ckey}={cval}",
                    "status": "UNVERIFIED_RUNTIME",
                    "detail": f"Static metadata/alarm intent only on '{target}'; runtime SLA behavior requires live verification.",
                })
    for node in ir.nodes:
        if node.kind == "site" and str(node.attributes.get("ssl_status", "")).lower() == "active":
            if target == "mangopanel":
                checks.append({"node_id": node.id, "constraint": "ssl_status=active", "status": "PASS", "detail": "Configuration rendered in OpenLiteSpeed vhost & ACME TLS flag (live handshake not tested offline)."})
            elif target == "kubernetes":
                checks.append({"node_id": node.id, "constraint": "ssl_status=active", "status": "PARTIAL", "detail": "TLS Ingress and placeholder TLS Secret emitted; requires live cert-manager/cert material."})
            elif target == "docker_compose":
                checks.append({"node_id": node.id, "constraint": "ssl_status=active", "status": "UNVERIFIED_RUNTIME", "detail": "Emitted as container env var; standalone Compose lacks automatic ACME termination."})
            else:
                checks.append({"node_id": node.id, "constraint": "ssl_status=active", "status": "UNVERIFIED_RUNTIME", "detail": "Requires ACM certificate ARN on AWS ALB HTTPS listener."})
        if node.kind == "storage" and "inodes" in node.attributes:
            if target == "mangopanel":
                checks.append({"node_id": node.id, "constraint": f"inodes={node.attributes['inodes']}", "status": "PASS", "detail": "Configuration stored in SQLite plans & quota.json (OS quota enforcement not tested offline)."})
            else:
                checks.append({"node_id": node.id, "constraint": f"inodes={node.attributes['inodes']}", "status": "UNVERIFIED_RUNTIME", "detail": f"Hard inode quotas are not enforced natively by '{target}'."})
    return checks


def evaluate_capabilities(ir: SemanticIR, target: str) -> EvaluationReport:
    """Evaluate how faithfully each Semantic IR node maps onto a target backend."""
    matrix = CAPABILITY_MATRIX.get(target)
    if matrix is None:
        raise ValueError(f"Unsupported target backend: {target}")

    counts: Dict[str, int] = {k: 0 for k in FIDELITY_WEIGHTS}
    diagnostics: List[CapabilityDiagnostic] = []
    total_weight = 0.0
    portable_count = 0

    for node in ir.nodes:
        fidelity, target_res, msg = matrix.get(
            node.kind,
            ("UNSUPPORTED", "none", f"No mapping defined for '{node.kind}' on target '{target}'."),
        )
        # Refine storage fidelity by storage kind on Terraform AWS (POSIX filesystem vs S3 object storage)
        if node.kind == "storage" and target == "terraform_aws":
            st_kind = str(node.attributes.get("kind", "filesystem")).lower()
            if st_kind == "object":
                fidelity = "EXACT"
                target_res = "aws_s3_bucket"
                msg = "Object storage maps directly to Amazon S3 bucket."
            elif st_kind == "block":
                fidelity = "PARTIAL"
                target_res = "aws_ebs_volume"
                msg = "Block storage maps partially to EBS volume (requires EC2 AZ attachment)."
            else:
                fidelity = "PARTIAL"
                target_res = "aws_efs_file_system"
                msg = "POSIX filesystem quota maps partially to Amazon EFS (inode limits are not enforced identically)."

        # Extension blocks matching the target provider can be marked PARTIAL instead of PROVIDER_SPECIFIC
        if node.kind == "extension":
            ext_provider = str(node.attributes.get("provider", node.name)).lower()
            if ext_provider == target:
                fidelity = "PARTIAL"
                msg = f"Target-native extension for '{target}' (non-portable to other backends)."

        weight = FIDELITY_WEIGHTS[fidelity]
        total_weight += weight
        counts[fidelity] = counts.get(fidelity, 0) + 1
        if fidelity in {"EXACT", "COMPOSED", "PARTIAL"}:
            portable_count += 1

        diagnostics.append(
            CapabilityDiagnostic(
                node_id=node.id,
                kind=node.kind,
                fidelity=fidelity,
                weight=weight,
                target_resource=target_res,
                message=msg,
            )
        )

    constraint_checks = _evaluate_mandatory_constraints(ir, target)
    n = len(ir.nodes)
    if n == 0:
        return EvaluationReport(
            target=target,
            portability_score=100.0,
            semantic_fidelity_score=100.0,
            expressiveness_coverage=100.0,
            total_nodes=0,
            counts_by_fidelity=counts,
            diagnostics=diagnostics,
            constraint_checks=constraint_checks,
        )

    semantic_fidelity = (total_weight / n) * 100.0
    portability_score = (portable_count / n) * 100.0
    supported_count = n - counts.get("UNSUPPORTED", 0)
    expressiveness = (supported_count / n) * 100.0

    return EvaluationReport(
        target=target,
        portability_score=portability_score,
        semantic_fidelity_score=semantic_fidelity,
        expressiveness_coverage=expressiveness,
        total_nodes=n,
        counts_by_fidelity=counts,
        diagnostics=diagnostics,
        constraint_checks=constraint_checks,
    )
