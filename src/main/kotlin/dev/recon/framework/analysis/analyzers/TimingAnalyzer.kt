package dev.recon.framework.analysis.analyzers

import dev.recon.framework.analysis.AnalysisResult
import dev.recon.framework.analysis.ResponseAnalyzer
import dev.recon.framework.core.model.HttpResponse
import kotlin.math.abs

/**
 * Detects significant timing differences between baseline and mutated responses.
 *
 * WHY TIMING MATTERS:
 * Timing is the ONLY signal for blind vulnerabilities — SQL injection, SSRF,
 * command injection — where the response content doesn't change but the server
 * takes longer to respond because it's executing something.
 *
 * EXAMPLES:
 * - Blind SQLi: `' AND SLEEP(5)--` causes a 5s delay
 * - SSRF: backend connecting to internal host adds latency
 * - WAF evasion: some WAFs introduce delay before blocking
 *
 * THRESHOLD DESIGN:
 * - Absolute threshold (e.g., 2000ms): catch clear delays
 * - Multiple-of-baseline (e.g., 3x): catch delays relative to server speed
 * - Both must trigger to avoid false positives on slow networks
 *
 * KNOWN LIMITATION:
 * Network jitter can cause false positives. For production use:
 * - Send baseline 3–5 times and average the response time
 * - Use a higher multiplier threshold on slow targets
 * This is a v1 implementation — calibration will be added later.
 */
class TimingAnalyzer(
    private val absoluteThresholdMs: Long = 2000L,     // Minimum delay to flag
    private val baselineMultiplier: Double = 3.0        // Mutated must be 3x baseline
) : ResponseAnalyzer {

    override val name = "Timing"

    override fun analyze(baseline: HttpResponse, mutated: HttpResponse): AnalysisResult? {
        val baselineTime = baseline.responseTimeMs.coerceAtLeast(1L) // avoid div-by-zero
        val mutatedTime = mutated.responseTimeMs
        val diff = mutatedTime - baselineTime

        // Only flag if both thresholds exceeded
        val isAbsolute = diff >= absoluteThresholdMs
        val isMultiple = mutatedTime >= (baselineTime * baselineMultiplier).toLong()

        if (!isAbsolute || !isMultiple) return null

        val confidence = when {
            diff >= 5000 -> 0.90    // 5+ second delay — very strong signal
            diff >= 3000 -> 0.75    // 3+ second delay — strong
            else -> 0.55            // 2+ second delay — possible (could be jitter)
        }

        return AnalysisResult(
            analyzerName = name,
            anomalyDetected = true,
            confidence = confidence,
            summary = "Response time increased: ${baselineTime}ms → ${mutatedTime}ms (diff=${diff}ms, ${
                "%.1f".format(mutatedTime.toDouble() / baselineTime)
            }x baseline)",
            details = mapOf(
                "baseline_ms" to baselineTime.toString(),
                "mutated_ms" to mutatedTime.toString(),
                "diff_ms" to diff.toString(),
                "multiplier" to "%.2f".format(mutatedTime.toDouble() / baselineTime)
            )
        )
    }
}
