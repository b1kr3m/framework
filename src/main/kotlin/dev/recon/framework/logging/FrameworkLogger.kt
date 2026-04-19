package dev.recon.framework.logging

import com.google.gson.GsonBuilder
import dev.recon.framework.core.model.Finding
import dev.recon.framework.core.model.HttpRequest
import dev.recon.framework.core.model.HttpResponse
import java.io.File
import java.time.Instant
import java.time.LocalDateTime
import java.time.format.DateTimeFormatter

/**
 * Structured logging system with separate streams for debug and findings.
 *
 * WHY SEPARATE STREAMS?
 * - Debug logs: noisy, temporary, for understanding execution flow
 * - Findings: valuable, permanent, for building your knowledge dataset
 * - Mixing them makes both useless
 *
 * WHY JSON FOR FINDINGS?
 * - Parseable by tools (jq, Python scripts, future UI)
 * - Structured data that can be queried
 * - Builds a dataset over time for pattern recognition
 *
 * WHY NOT USE SLF4J/LOG4J?
 * - Adds dependency complexity for minimal benefit in a Burp extension
 * - We need structured output (JSON), not just text lines
 * - Burp has its own logging API we integrate with
 */
class FrameworkLogger(
    private val outputDir: File,
    private val debugEnabled: Boolean = true,
    private val burpLogger: ((String) -> Unit)? = null  // Optional Burp output stream
) {
    private val gson = GsonBuilder()
        .setPrettyPrinting()
        .disableHtmlEscaping()
        .create()

    private val sessionId: String = LocalDateTime.now()
        .format(DateTimeFormatter.ofPattern("yyyyMMdd_HHmmss"))

    private val debugFile: File
    private val findingsFile: File
    private val requestLogDir: File

    init {
        outputDir.mkdirs()
        debugFile = File(outputDir, "debug_$sessionId.log")
        findingsFile = File(outputDir, "findings_$sessionId.jsonl")
        requestLogDir = File(outputDir, "requests_$sessionId").also { it.mkdirs() }
    }

    /**
     * Debug log — for execution flow, errors, module internals.
     * Goes to file AND optionally to Burp's output tab.
     */
    fun debug(source: String, message: String) {
        if (!debugEnabled) return
        val line = "[${Instant.now()}] [$source] $message"
        debugFile.appendText("$line\n")
        burpLogger?.invoke(line)
    }

    /**
     * Info log — important milestones (module started, completed, etc.)
     * Always logged regardless of debug flag.
     */
    fun info(source: String, message: String) {
        val line = "[${Instant.now()}] [INFO] [$source] $message"
        debugFile.appendText("$line\n")
        burpLogger?.invoke(line)
    }

    /**
     * Error log — exceptions and failures.
     */
    fun error(source: String, message: String, throwable: Throwable? = null) {
        val line = "[${Instant.now()}] [ERROR] [$source] $message"
        debugFile.appendText("$line\n")
        throwable?.let { debugFile.appendText("${it.stackTraceToString()}\n") }
        burpLogger?.invoke(line)
    }

    /**
     * Record a finding as a structured JSON line.
     * JSON Lines format (one JSON object per line) — easy to parse with jq.
     */
    fun recordFinding(finding: Finding) {
        val record = mapOf(
            "timestamp" to finding.timestamp.toString(),
            "title" to finding.title,
            "severity" to finding.severity.name,
            "confidence" to finding.confidence,
            "module" to finding.moduleName,
            "technique" to finding.technique,
            "description" to finding.description,
            "evidence" to finding.evidence,
            "original_request" to serializeRequest(finding.originalRequest),
            "mutated_request" to serializeRequest(finding.mutatedRequest),
            "baseline_response" to serializeResponse(finding.baselineResponse),
            "mutated_response" to serializeResponse(finding.mutatedResponse)
        )
        findingsFile.appendText("${gson.toJson(record)}\n")
        info("FINDING", finding.toString())
    }

    /**
     * Log a request/response pair for the dataset.
     * This is the "learning over time" part — every interaction is recorded.
     */
    fun logRequestResponse(
        label: String,
        request: HttpRequest,
        response: HttpResponse,
        moduleName: String
    ) {
        val record = mapOf(
            "timestamp" to Instant.now().toString(),
            "label" to label,
            "module" to moduleName,
            "request" to serializeRequest(request),
            "response" to serializeResponse(response)
        )
        val file = File(requestLogDir, "${moduleName}_${System.nanoTime()}.json")
        file.writeText(gson.toJson(record))
    }

    private fun serializeRequest(req: HttpRequest): Map<String, Any?> = mapOf(
        "method" to req.method,
        "path" to req.path,
        "headers" to req.headers.map { "${it.name}: ${it.value}" },
        "body" to req.body?.let { String(it, Charsets.UTF_8) },
        "metadata" to req.metadata
    )

    private fun serializeResponse(resp: HttpResponse): Map<String, Any?> = mapOf(
        "status" to resp.statusCode,
        "headers" to resp.headers.map { "${it.name}: ${it.value}" },
        "body_length" to resp.bodyLength,
        "body_preview" to resp.bodyText.take(500),  // First 500 chars only — prevent huge logs
        "response_time_ms" to resp.responseTimeMs
    )
}
