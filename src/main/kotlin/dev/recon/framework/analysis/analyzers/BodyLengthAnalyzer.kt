package dev.recon.framework.analysis.analyzers

import dev.recon.framework.analysis.AnalysisResult
import dev.recon.framework.analysis.ResponseAnalyzer
import dev.recon.framework.core.model.HttpResponse
import kotlin.math.abs

/**
 * Detects significant differences in response body length.
 *
 * WHY BODY LENGTH?
 * - Quick, cheap comparison (no content parsing)
 * - Large length differences often indicate different responses entirely
 * - Small length differences can indicate reflection or injection
 *
 * THRESHOLDS:
 * - Absolute difference: catches small responses where % is misleading
 *   (10 bytes vs 20 bytes = 100% diff but probably noise)
 * - Percentage difference: catches meaningful changes in large responses
 *   (50000 bytes vs 51000 bytes = 2% diff, probably noise)
 *
 * KNOWN LIMITATION:
 * - Doesn't catch content changes that preserve length
 *   (e.g., "blocked" → "allowed" might be same length)
 * - That's why ContentAnalyzer exists separately
 */
class BodyLengthAnalyzer(
    private val significantDiffBytes: Int = 50,
    private val significantDiffPercent: Double = 0.10  // 10%
) : ResponseAnalyzer {
    override val name = "BodyLength"

    override fun analyze(baseline: HttpResponse, mutated: HttpResponse): AnalysisResult? {
        val diff = abs(mutated.bodyLength - baseline.bodyLength)
        if (diff == 0) return null

        val baselineLen = baseline.bodyLength.coerceAtLeast(1)  // Avoid division by zero
        val percentDiff = diff.toDouble() / baselineLen

        // Both thresholds must be exceeded to avoid false positives on tiny or huge responses
        val isSignificant = diff >= significantDiffBytes && percentDiff >= significantDiffPercent

        if (!isSignificant) return null

        val confidence = when {
            percentDiff > 0.50 -> 0.85    // 50%+ change — very different response
            percentDiff > 0.20 -> 0.65    // 20-50% — notable
            else -> 0.45                   // 10-20% — worth investigating
        }

        return AnalysisResult(
            analyzerName = name,
            anomalyDetected = true,
            confidence = confidence,
            summary = "Body length changed: ${baseline.bodyLength} → ${mutated.bodyLength} " +
                    "(diff=$diff, ${"%.1f".format(percentDiff * 100)}%)",
            details = mapOf(
                "baseline_length" to baseline.bodyLength.toString(),
                "mutated_length" to mutated.bodyLength.toString(),
                "absolute_diff" to diff.toString(),
                "percent_diff" to "%.2f".format(percentDiff)
            )
        )
    }
}
