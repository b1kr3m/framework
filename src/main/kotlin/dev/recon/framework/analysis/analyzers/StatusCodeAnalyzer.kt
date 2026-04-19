package dev.recon.framework.analysis.analyzers

import dev.recon.framework.analysis.AnalysisResult
import dev.recon.framework.analysis.ResponseAnalyzer
import dev.recon.framework.core.model.HttpResponse

/**
 * Detects status code changes between baseline and mutated responses.
 *
 * This is the single most important signal for WAF bypass testing:
 * - 403 → 200 = possible WAF bypass
 * - 200 → 500 = possible injection point
 * - 200 → 302 = possible access control issue
 *
 * Confidence is scaled based on the type of transition:
 * - Blocked → allowed (403/401 → 200): HIGHEST confidence
 * - Success → error (200 → 500): HIGH confidence
 * - Minor variation (200 → 201): LOW confidence
 */
class StatusCodeAnalyzer : ResponseAnalyzer {
    override val name = "StatusCode"

    override fun analyze(baseline: HttpResponse, mutated: HttpResponse): AnalysisResult? {
        if (baseline.statusCode == mutated.statusCode) return null

        val confidence = calculateConfidence(baseline.statusCode, mutated.statusCode)

        return AnalysisResult(
            analyzerName = name,
            anomalyDetected = true,
            confidence = confidence,
            summary = "Status changed: ${baseline.statusCode} → ${mutated.statusCode}",
            details = mapOf(
                "baseline_status" to baseline.statusCode.toString(),
                "mutated_status" to mutated.statusCode.toString(),
                "transition_type" to classifyTransition(baseline.statusCode, mutated.statusCode)
            )
        )
    }

    private fun calculateConfidence(baseline: Int, mutated: Int): Double = when {
        // WAF bypass signals — very high confidence
        baseline in 400..499 && mutated in 200..299 -> 0.95
        // Error signals — something broke, likely interesting
        baseline in 200..299 && mutated in 500..599 -> 0.85
        // Redirect changes
        baseline in 200..299 && mutated in 300..399 -> 0.70
        baseline in 300..399 && mutated in 200..299 -> 0.70
        // Same class but different code — minor
        baseline / 100 == mutated / 100 -> 0.30
        // Everything else
        else -> 0.60
    }

    private fun classifyTransition(baseline: Int, mutated: Int): String = when {
        baseline in 400..499 && mutated in 200..299 -> "BLOCKED_TO_ALLOWED"
        baseline in 200..299 && mutated in 500..599 -> "SUCCESS_TO_ERROR"
        baseline in 200..299 && mutated in 300..399 -> "SUCCESS_TO_REDIRECT"
        baseline in 200..299 && mutated in 400..499 -> "SUCCESS_TO_BLOCKED"
        else -> "OTHER"
    }
}
