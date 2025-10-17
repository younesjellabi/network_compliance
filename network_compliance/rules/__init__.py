"""
Expose available compliance rule sets for scripts and tooling.
"""

from .http import evaluate_http_services

RULESETS = {
    "http-services": evaluate_http_services,
}

__all__ = ["evaluate_http_services", "RULESETS"]
