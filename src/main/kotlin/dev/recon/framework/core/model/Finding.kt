package dev.recon.framework.core.model

import java.time.Instant

/**
 * A structured finding produced by a testing module.
 *
 * WHY structured findings instead of log lines?
 * - Findings can be filtered, sorted, deduplicated
 * - They build a searchable dataset over time
 * - They can be exported to different formats (JSON, Burp issues, reports)
 *
 * WHY confidence as a Double?
 * - Binary "vulnerable/not" is almost never accurate
 * - Real security testing is probabilistic — "this looks unusual with 73% confidence"
 * - Allows tuning thresholds per module as you learn false positive patterns
 */
data class Finding(
    val title: String,
    val severity: Severity,
    val confidence: Double,          // 0.0 to 1.0
    val description: String,
    val moduleName: String,
    val technique: String,            // Which mutation/strategy produced this
    val originalRequest: HttpRequest,
    val mutatedRequest: HttpRequest,
    val baselineResponse: HttpResponse,
    val mutatedResponse: HttpResponse,
    val evidence: Map<String, String> = emptyMap(),  // Key observations
    val timestamp: Instant = Instant.now()
) {
    override fun toString(): String =
        "Finding[$severity/${"%.0f".format(confidence * 100)}%] $title ($moduleName::$technique)"
}

enum class Severity {
    INFO,       // Interesting behavior, worth noting
    LOW,        // Minor anomaly, unlikely exploitable
    MEDIUM,     // Notable difference, warrants investigation
    HIGH,       // Strong signal of vulnerability
    CRITICAL    // Very high confidence of exploitable issue
}
