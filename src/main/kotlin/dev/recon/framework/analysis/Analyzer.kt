package dev.recon.framework.analysis

import dev.recon.framework.core.model.HttpResponse

/**
 * Compares a baseline response against a mutated response to detect anomalies.
 *
 * WHY PLUGGABLE ANALYZERS?
 *
 * Different vulnerability classes produce different signals:
 * - WAF bypass → status code changes (403 → 200)
 * - Injection → content changes (error messages, reflected data)
 * - Timing attacks → response time differences
 * - Cache poisoning → header differences
 *
 * By making analyzers pluggable, each module can pick the relevant analyzers
 * for its technique. A WAF bypass module cares about status codes. An injection
 * module cares about content reflection.
 *
 * WHY AnalysisResult WITH CONFIDENCE?
 * - A status code change from 200→500 is a strong signal (high confidence)
 * - A 2-byte body length difference might be noise (low confidence)
 * - Modules should aggregate confidence across multiple analyzers
 */
interface ResponseAnalyzer {
    /** Human-readable name */
    val name: String

    /**
     * Compare baseline and mutated responses.
     *
     * @return AnalysisResult with findings, or null if nothing notable detected
     */
    fun analyze(baseline: HttpResponse, mutated: HttpResponse): AnalysisResult?
}

/**
 * Result of a single analyzer's comparison.
 */
data class AnalysisResult(
    val analyzerName: String,
    val anomalyDetected: Boolean,
    val confidence: Double,           // 0.0 to 1.0
    val summary: String,              // Human-readable: "Status changed 403 → 200"
    val details: Map<String, String> = emptyMap()  // Structured evidence
)
