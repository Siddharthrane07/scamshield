import logging
import asyncio
import time
from typing import List, Dict, Any
from app.services.track_a_url import TrackAURLIntel
from app.services.track_b_domain import TrackBDomainIntel
from app.services.track_c_sandbox import TrackCSandbox
from app.services.track_d_ml import ml_engine

logger = logging.getLogger("scamshield.scoring")


def compute_dom_risk_score(dom_signals: Dict[str, Any], url_score: int = 0, domain_score: int = 0) -> int:
    """
    Compute contextual DOM risk (0-100) from bounded sandbox signals.
    Avoids flagging legitimate login pages at 100 solely for having a password input.
    """
    if not dom_signals:
        return 0

    has_auth = bool(dom_signals.get("has_auth_inputs"))
    has_payment = bool(dom_signals.get("has_payment_forms"))
    external_forms = int(dom_signals.get("form_actions_external", 0) or 0)
    cross_iframes = int(dom_signals.get("iframe_cross_origin", 0) or 0)
    autocomplete_off = bool(dom_signals.get("has_autocomplete_off"))
    meta_refresh = bool(dom_signals.get("meta_refresh_detected"))
    redirected_cross = bool(dom_signals.get("redirected_cross_domain"))

    score = 0

    if has_payment:
        score += 30
    elif has_auth:
        score += 15  # Normal login page on an established domain stays low

    # Credential-harvesting / cloaking multipliers
    if (has_auth or has_payment) and external_forms > 0:
        score += 45
    elif external_forms > 0:
        score += 25

    if (has_auth or has_payment) and redirected_cross:
        score += 25
    elif redirected_cross and meta_refresh:
        score += 20

    if (has_auth or has_payment) and cross_iframes > 0:
        score += 20
    if (has_auth or has_payment) and autocomplete_off:
        score += 15
    if (has_auth or has_payment) and meta_refresh:
        score += 15

    # Corroborate sensitive forms with Track A/B risk (e.g. brand-new or typosquatted domain)
    if (has_auth or has_payment) and (url_score >= 40 or domain_score >= 40):
        score += 25

    return min(100, max(0, score))


class ScoringService:
    @classmethod
    async def run_pipeline(cls, normalized_text: str, urls: List[str]) -> Dict[str, Any]:
        """
        Layer 5 (Sync Core) & Layer 6 (Weighted Risk score computation).
        Coordinates parallel tracks A, B, C, D, aggregates results,
        handles sandbox status semantics, and computes weighted risk score.
        """
        start_time = time.time()

        # 1. Routing Decision (Layer 3 Condition 2)
        has_url = len(urls) > 0

        track_a_res = None
        track_b_res = None
        track_c_res = None
        track_d_res = None

        # Layer 5: Asynchronous Gather Barrier
        if not has_url:
            logger.info("No URL present in input. Bypassing Tracks A, B, C. Routing only to Track D (ML).")
            track_d_res = await ml_engine.analyze(normalized_text)
            track_a_res = {"status": "bypassed", "max_risk_score": 0}
            track_b_res = {"status": "bypassed", "max_risk_score": 0}
            track_c_res = {"status": "bypassed", "sandbox_status": "skipped", "risk_weight": 0}
        else:
            logger.info(f"URLs found: {urls}. Fanning out to Tracks A, B, C, D in parallel.")
            results = await asyncio.gather(
                TrackAURLIntel.analyze(urls),
                TrackBDomainIntel.analyze(urls),
                TrackCSandbox.analyze(urls),
                ml_engine.analyze(normalized_text),
                return_exceptions=True
            )

            track_a_res = results[0] if not isinstance(results[0], Exception) else {"status": "failed", "max_risk_score": 50, "error": str(results[0])}
            track_b_res = results[1] if not isinstance(results[1], Exception) else {"status": "failed", "max_risk_score": 50, "error": str(results[1])}
            track_c_res = results[2] if not isinstance(results[2], Exception) else {"status": "failed", "sandbox_status": "error", "risk_weight": 0, "error": str(results[2])}
            track_d_res = results[3] if not isinstance(results[3], Exception) else {"status": "failed", "risk_score": 50, "error": str(results[3])}

            if isinstance(results[2], Exception):
                logger.error(f"Track C (Sandbox) threw an unhandled exception: {results[2]}")

        # Layer 6: Weighted Risk Score Computation
        ml_score = track_d_res.get("risk_score", 0)
        url_score = track_a_res.get("max_risk_score", 0) if isinstance(track_a_res, dict) else 0
        domain_score = track_b_res.get("max_risk_score", 0) if isinstance(track_b_res, dict) else 0

        sandbox_status = track_c_res.get("sandbox_status", "skipped")
        sandbox_screenshot = track_c_res.get("screenshot_base64")

        sandbox_completed = sandbox_status == "completed"
        sandbox_incomplete = has_url and not sandbox_completed

        # Base weights: ML (40%), URL (25%), Domain (20%), Sandbox (15%)
        if not has_url:
            aggregated_score = ml_score
            redistribution_active = False
            applied_weights = {"ML": 1.0, "URL": 0.0, "Domain": 0.0, "Sandbox": 0.0}
            sandbox_score = 0
            timeout_penalty = 0
        elif not sandbox_completed:
            # Redistribute 15% sandbox weight proportionally to active tracks:
            # ML: 40/85 (~47.1%) | URL: 25/85 (~29.4%) | Domain: 20/85 (~23.5%)
            w_ml = 40 / 85
            w_url = 25 / 85
            w_domain = 20 / 85
            weighted_score = (ml_score * w_ml) + (url_score * w_url) + (domain_score * w_domain)

            # Separate policy blocks, slow/hostile timeouts, and infrastructure failures
            if sandbox_status == "blocked":
                timeout_penalty = 15
                logger.info("Applying sandbox policy-block penalty: +15 risk points")
            elif sandbox_status in ("timeout", "hostile_timeout"):
                timeout_penalty = 6
                logger.info("Applying sandbox timeout penalty: +6 risk points")
            else:
                # 'unavailable', 'error', 'failed', 'skipped' -> 0 penalty (don't blame URL for infra failure)
                timeout_penalty = 0

            aggregated_score = int(weighted_score) + timeout_penalty
            redistribution_active = True
            applied_weights = {"ML": round(w_ml, 3), "URL": round(w_url, 3), "Domain": round(w_domain, 3), "Sandbox": 0.0}
            sandbox_score = None
        else:
            sandbox_signals = track_c_res.get("dom_signals", {})
            sandbox_score = compute_dom_risk_score(sandbox_signals, url_score=url_score, domain_score=domain_score)

            weighted_score = (ml_score * 0.40) + (url_score * 0.25) + (domain_score * 0.20) + (sandbox_score * 0.15)
            aggregated_score = int(weighted_score)
            redistribution_active = False
            applied_weights = {"ML": 0.40, "URL": 0.25, "Domain": 0.20, "Sandbox": 0.15}
            timeout_penalty = 0

        final_score = min(100, max(0, aggregated_score))

        # Risk classification thresholds (never mark unverified URLs as 'Safe')
        if final_score > 60:
            category = "High Risk"
        elif final_score > 30 or sandbox_incomplete:
            category = "Suspicious"
        else:
            category = "Safe"

        execution_time = time.time() - start_time
        logger.info(f"Pipeline executed in {execution_time:.3f}s. Aggregated risk score: {final_score} ({category})")

        return {
            "risk_score": final_score,
            "risk_category": category,
            "execution_time_seconds": round(execution_time, 3),
            "redistribution_applied": redistribution_active,
            "applied_weights": applied_weights,
            "screenshot_base64": sandbox_screenshot,
            "tracks": {
                "track_a_url_intel": track_a_res,
                "track_b_domain_intel": track_b_res,
                "track_c_sandbox": track_c_res,
                "track_d_ml_engine": track_d_res
            },
            "scores_summary": {
                "ml_score": ml_score,
                "url_score": url_score,
                "domain_score": domain_score,
                "sandbox_score": sandbox_score,
                "timeout_penalty_applied": timeout_penalty,
                "incomplete_evidence": sandbox_incomplete,
            }
        }