"""Deterministic Business-Risk Scoring Engine & Executive Narrative Builder."""

from __future__ import annotations

from typing import Iterable

EXPOSURE_MULTIPLIERS = {
    "Internet-Facing": 1.25,
    "Internal-DMZ": 1.0,
    "Restricted-LAN": 0.80,
}

SEVERITY_LIKELIHOOD_BASE = {
    "Critical": 4.7,
    "High": 3.9,
    "Medium": 2.9,
    "Low": 1.8,
}

SLA_BY_LEVEL = {
    "Critical": 3,
    "High": 7,
    "Medium": 30,
    "Low": 60,
}


def classify_risk_level(score: float) -> str:
    """Classify a 0-100 risk score into an enterprise tier."""
    if score >= 80.0:
        return "Critical"
    if score >= 58.0:
        return "High"
    if score >= 32.0:
        return "Medium"
    return "Low"


def calculate_risk_metrics(
    *,
    asset_name: str,
    asset_type: str,
    business_criticality: int,
    confidentiality_weight: int,
    integrity_weight: int,
    availability_weight: int,
    exposure: str,
    vuln_title: str,
    severity: str,
    cvss_score: float,
    vuln_status: str,
    control_codes: Iterable[str],
    finding_kind: str = "Automated",
    likelihood_override: float | None = None,
    impact_override: float | None = None,
) -> dict:
    """Compute likelihood (1-5), business impact (1-5), inherent & residual score (0-100), and GRC narrative."""
    sev_norm = severity if severity in SEVERITY_LIKELIHOOD_BASE else "Medium"
    exp_mult = EXPOSURE_MULTIPLIERS.get(exposure, 1.0)

    # Blend CVSS normalized (0-5) with scanner/VAPT confidence and exposure
    cvss_scaled = max(1.0, min(5.0, (cvss_score / 10.0) * 5.0))
    kind_bonus = 0.25 if finding_kind == "VAPT" else 0.0
    likelihood = round(
        min(5.0, max(1.0, likelihood_override if likelihood_override is not None else (0.55 * cvss_scaled + 0.45 * SEVERITY_LIKELIHOOD_BASE[sev_norm] + kind_bonus))),
        2,
    )

    cia_avg = (confidentiality_weight + integrity_weight + availability_weight) / 3.0
    derived_impact = 0.55 * float(business_criticality) + 0.45 * cia_avg
    impact = round(
        min(5.0, max(1.0, impact_override if impact_override is not None else derived_impact)),
        2,
    )

    # Raw inherent score: normalized (likelihood * impact * exposure) out of (5 * 5 * 1.25 = 31.25)
    raw_score = ((likelihood * impact * exp_mult) / 31.25) * 100.0
    inherent = round(min(99.5, max(8.0, raw_score)), 1)

    status_lower = vuln_status.lower()
    if status_lower == "verified":
        residual = round(max(4.0, inherent * 0.12), 1)
    elif status_lower == "remediated":
        residual = round(max(8.0, inherent * 0.28), 1)
    elif status_lower == "false positive":
        residual = 0.0
    elif status_lower == "in progress":
        residual = round(inherent * 0.78, 1)
    else:
        residual = inherent

    active_level = classify_risk_level(residual if residual > 0 else inherent)
    inherent_level = classify_risk_level(inherent)
    sla_days = SLA_BY_LEVEL.get(inherent_level, 14)

    controls_list = sorted(set(control_codes))
    controls_str = ", ".join(controls_list) if controls_list else "A.8.8"
    tier_label = (
        "business-critical"
        if business_criticality >= 4
        else "moderately important"
        if business_criticality == 3
        else "supporting"
    )

    if status_lower == "verified":
        narrative = (
            f"VERIFIED FIX: Finding '{vuln_title}' on {tier_label} {asset_type} '{asset_name}' "
            f"(Criticality {business_criticality}/5) had an inherent organizational risk of {inherent}/100, "
            f"which is now reduced to residual risk {residual}/100 after fix verification under ISO 27001 controls {controls_str}."
        )
    else:
        narrative = (
            f"This vulnerability ('{vuln_title}', CVSS {cvss_score:.1f}) affects a {tier_label} {asset_type} "
            f"('{asset_name}', {exposure}, Criticality {business_criticality}/5), creates a {active_level.upper()} organizational risk "
            f"(Score {residual}/100; Likelihood {likelihood}/5 x Business Impact {impact}/5), requires remediation within "
            f"{sla_days} days, and is tracked against ISO 27001 controls {controls_str}."
        )

    return {
        "likelihood_score": likelihood,
        "impact_score": impact,
        "exposure_multiplier": exp_mult,
        "inherent_risk_score": inherent,
        "residual_risk_score": residual,
        "risk_level": active_level,
        "sla_days": sla_days,
        "assessment_mode": "DETERMINISTIC_BUSINESS_MODEL",
        "business_narrative": narrative,
    }
