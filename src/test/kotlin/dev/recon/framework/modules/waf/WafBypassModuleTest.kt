package dev.recon.framework.modules.waf

import dev.recon.framework.analysis.analyzers.StatusCodeAnalyzer
import dev.recon.framework.core.context.FrameworkContext
import dev.recon.framework.core.model.HttpHeader
import dev.recon.framework.core.model.HttpRequest
import dev.recon.framework.core.model.HttpResponse
import dev.recon.framework.core.model.Severity
import dev.recon.framework.logging.FrameworkLogger
import dev.recon.framework.transport.MockTransport
import java.io.File
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

class WafBypassModuleTest {

    private fun makeContext(transport: MockTransport): FrameworkContext {
        val logger = FrameworkLogger(
            outputDir = File(System.getProperty("java.io.tmpdir"), "recon-test-${System.nanoTime()}"),
            debugEnabled = false  // Suppress output during tests
        )
        return FrameworkContext(
            transport = transport,
            logger = logger,
            analyzers = listOf(StatusCodeAnalyzer())
        )
    }

    private val testRequest = HttpRequest(
        method = "GET",
        path = "/api/admin",
        headers = listOf(
            HttpHeader("Host", "example.com"),
            HttpHeader("User-Agent", "Mozilla/5.0")
        )
    )

    @Test
    fun `module ID and category are correctly set`() {
        val module = WafBypassModule()
        assertEquals("waf-bypass", module.id)
        assertEquals("waf", module.category)
    }

    @Test
    fun `returns no findings when all responses match baseline`() {
        // Transport always returns 200 — no anomaly
        val transport = MockTransport(defaultResponse = HttpResponse(statusCode = 200))
        val context = makeContext(transport)
        val module = WafBypassModule()

        val findings = module.run(testRequest, context)

        assertTrue(findings.isEmpty(), "Should have no findings when responses are uniform")
    }

    @Test
    fun `detects WAF bypass when mutation returns 200 but baseline was 403`() {
        // Baseline: 403, mutations: 200 for requests with X-Forwarded-For
        val transport = MockTransport { req ->
            when {
                req.header("X-Forwarded-For") != null -> HttpResponse(statusCode = 200)
                else -> HttpResponse(statusCode = 403)
            }
        }
        val context = makeContext(transport)
        val module = WafBypassModule()

        val findings = module.run(testRequest, context)

        assertTrue(findings.isNotEmpty(), "Should detect anomaly when mutation changes status code")

        val highFindings = findings.filter { it.severity in listOf(Severity.HIGH, Severity.MEDIUM) }
        assertTrue(highFindings.isNotEmpty(), "Bypass should produce at least MEDIUM severity finding")
    }

    @Test
    fun `sends more requests than 1 (baseline + mutations)`() {
        val transport = MockTransport(defaultResponse = HttpResponse(statusCode = 200))
        val context = makeContext(transport)
        val module = WafBypassModule()

        module.run(testRequest, context)

        // We expect at least: 1 baseline + several mutations
        assertTrue(
            transport.sentRequests.size > 5,
            "Should send baseline + multiple mutations, got ${transport.sentRequests.size}"
        )
    }

    @Test
    fun `original request is never mutated by module`() {
        val transport = MockTransport(defaultResponse = HttpResponse(statusCode = 200))
        val context = makeContext(transport)
        val module = WafBypassModule()

        val originalMethod = testRequest.method
        val originalPath = testRequest.path
        val originalHeaderCount = testRequest.headers.size

        module.run(testRequest, context)

        // Original request fields unchanged
        assertEquals(originalMethod, testRequest.method)
        assertEquals(originalPath, testRequest.path)
        assertEquals(originalHeaderCount, testRequest.headers.size)
    }

    @Test
    fun `findings contain original and mutated requests`() {
        val transport = MockTransport { req ->
            if (req.headers("Host").size > 1) HttpResponse(statusCode = 200)
            else HttpResponse(statusCode = 403)
        }
        val context = makeContext(transport)
        val module = WafBypassModule()

        val findings = module.run(testRequest, context)

        findings.forEach { finding ->
            assertEquals(testRequest.method, finding.originalRequest.method)
            assertEquals(testRequest.path, finding.originalRequest.path)
            assertEquals("WAF Bypass", finding.moduleName)
        }
    }
}
