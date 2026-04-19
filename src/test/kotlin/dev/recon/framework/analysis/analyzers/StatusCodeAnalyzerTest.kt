package dev.recon.framework.analysis.analyzers

import dev.recon.framework.core.model.HttpHeader
import dev.recon.framework.core.model.HttpResponse
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

class StatusCodeAnalyzerTest {

    private val analyzer = StatusCodeAnalyzer()

    @Test
    fun `returns null when status codes are equal`() {
        val baseline = HttpResponse(statusCode = 200)
        val mutated = HttpResponse(statusCode = 200)
        assertNull(analyzer.analyze(baseline, mutated))
    }

    @Test
    fun `detects 403 to 200 transition with high confidence`() {
        val baseline = HttpResponse(statusCode = 403)
        val mutated = HttpResponse(statusCode = 200)

        val result = analyzer.analyze(baseline, mutated)

        assertNotNull(result)
        assertTrue(result.anomalyDetected)
        assertTrue(result.confidence >= 0.90, "WAF bypass should have >= 90% confidence, got ${result.confidence}")
        assertEquals("BLOCKED_TO_ALLOWED", result.details["transition_type"])
    }

    @Test
    fun `detects 200 to 500 transition with high confidence`() {
        val baseline = HttpResponse(statusCode = 200)
        val mutated = HttpResponse(statusCode = 500)

        val result = analyzer.analyze(baseline, mutated)

        assertNotNull(result)
        assertTrue(result.confidence >= 0.80)
        assertEquals("SUCCESS_TO_ERROR", result.details["transition_type"])
    }

    @Test
    fun `detects minor transitions with low confidence`() {
        val baseline = HttpResponse(statusCode = 200)
        val mutated = HttpResponse(statusCode = 201)

        val result = analyzer.analyze(baseline, mutated)

        assertNotNull(result)
        assertTrue(result.confidence < 0.50, "Minor code change should have low confidence")
    }

    @Test
    fun `summary contains both status codes`() {
        val result = analyzer.analyze(HttpResponse(403), HttpResponse(200))
        assertNotNull(result)
        assertTrue(result.summary.contains("403"))
        assertTrue(result.summary.contains("200"))
    }
}
