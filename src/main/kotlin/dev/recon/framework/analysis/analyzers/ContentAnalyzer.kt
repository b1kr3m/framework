package dev.recon.framework.analysis.analyzers

import dev.recon.framework.analysis.AnalysisResult
import dev.recon.framework.analysis.ResponseAnalyzer
import dev.recon.framework.core.model.HttpResponse

/**
 * Detects specific keywords/patterns in mutated responses that differ from baseline.
 *
 * USE CASES:
 * - WAF block page detection ("Access Denied", "Forbidden", "blocked")
 * - Error disclosure ("SQL syntax", "stack trace", "Exception")
 * - Reflection detection (detecting injected payloads in response)
 *
 * WHY KEYWORD-BASED INSTEAD OF FULL DIFF?
 * - Full text diff is expensive and produces noise on dynamic pages
 * - Keywords are fast, specific, and actionable
 * - You can add domain-specific keywords as you learn (WAF signatures, etc.)
 *
 * EXTENSIBILITY:
 * - Pass custom keyword sets per use case
 * - Default set covers common WAF/error patterns
 */
class ContentAnalyzer(
    private val interestingPatterns: List<PatternCheck> = defaultPatterns()
) : ResponseAnalyzer {
    override val name = "Content"

    override fun analyze(baseline: HttpResponse, mutated: HttpResponse): AnalysisResult? {
        val findings = mutableListOf<String>()
        val details = mutableMapOf<String, String>()

        for (pattern in interestingPatterns) {
            val inBaseline = pattern.regex.containsMatchIn(baseline.bodyText)
            val inMutated = pattern.regex.containsMatchIn(mutated.bodyText)

            when {
                // Pattern appeared in mutated but not baseline — something changed
                !inBaseline && inMutated -> {
                    findings.add("Pattern APPEARED: '${pattern.name}'")
                    details["appeared_${pattern.name}"] = "true"
                }
                // Pattern disappeared from mutated — WAF bypass?
                inBaseline && !inMutated -> {
                    findings.add("Pattern DISAPPEARED: '${pattern.name}'")
                    details["disappeared_${pattern.name}"] = "true"
                }
            }
        }

        if (findings.isEmpty()) return null

        val confidence = when {
            findings.size >= 3 -> 0.90    // Multiple pattern changes — very significant
            findings.size == 2 -> 0.75
            else -> 0.60
        }

        return AnalysisResult(
            analyzerName = name,
            anomalyDetected = true,
            confidence = confidence,
            summary = findings.joinToString("; "),
            details = details
        )
    }

    companion object {
        fun defaultPatterns(): List<PatternCheck> = listOf(
            // WAF/block indicators
            PatternCheck("waf_block", Regex("(?i)(access denied|forbidden|blocked|not allowed|request rejected)")),
            PatternCheck("waf_signature", Regex("(?i)(mod_security|cloudflare|akamai|imperva|aws waf)")),

            // Error indicators
            PatternCheck("sql_error", Regex("(?i)(sql syntax|mysql|postgresql|ora-\\d|sqlite)")),
            PatternCheck("stack_trace", Regex("(?i)(exception|stack trace|at \\w+\\.\\w+\\()")),
            PatternCheck("debug_info", Regex("(?i)(debug|traceback|internal server error)")),

            // Interesting response indicators
            PatternCheck("redirect", Regex("(?i)(location:\\s*http|window\\.location|meta.*refresh)")),
            PatternCheck("auth_related", Regex("(?i)(login|sign.?in|unauthorized|session expired)"))
        )
    }
}

data class PatternCheck(
    val name: String,
    val regex: Regex
)
