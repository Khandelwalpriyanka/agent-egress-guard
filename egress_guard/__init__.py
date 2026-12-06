"""agent-egress-guard: a default-deny egress layer for tool-using AI agents."""

from .guard import EgressGuard
from .models import Decision, Finding, OutboundRequest, Severity
from .policy import Destination, Layers, Policy, default_policy

__all__ = [
    "Decision",
    "Destination",
    "EgressGuard",
    "Finding",
    "Layers",
    "OutboundRequest",
    "Policy",
    "Severity",
    "default_policy",
]
__version__ = "0.1.0"
