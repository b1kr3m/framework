package dev.recon.framework.transport

import dev.recon.framework.core.model.HttpRequest
import dev.recon.framework.core.model.HttpResponse

/**
 * A mock transport for unit testing modules without a running Burp instance.
 *
 * WHY THIS IS CRITICAL:
 * Without a mock transport, you cannot test your modules at all unless Burp is
 * running. That makes testing slow, manual, and painful. With MockTransport you can:
 * - Write fast JVM unit tests (milliseconds, not seconds)
 * - Test that your mutation logic generates the right requests
 * - Test that your analysis logic detects the right signals
 * - Run tests in CI without Burp
 *
 * USAGE PATTERNS:
 *
 * 1. Always return a fixed response:
 *    MockTransport(defaultResponse = HttpResponse(200, ...))
 *
 * 2. Return different responses per request (for testing anomaly detection):
 *    MockTransport { req ->
 *        if (req.header("X-Forwarded-For") != null) HttpResponse(200, ...)
 *        else HttpResponse(403, ...)
 *    }
 *
 * 3. Track which requests were sent (to verify mutation logic):
 *    val transport = MockTransport(...)
 *    module.run(request, context)
 *    assert(transport.sentRequests.size == 5)
 */
class MockTransport(
    private val defaultResponse: HttpResponse = HttpResponse(statusCode = 200),
    private val responseFactory: ((HttpRequest) -> HttpResponse)? = null
) : HttpTransport {

    override val name = "MockTransport"

    /** All requests sent through this transport — inspect in tests */
    val sentRequests = mutableListOf<HttpRequest>()

    override fun send(request: HttpRequest): HttpResponse {
        sentRequests.add(request)
        return responseFactory?.invoke(request) ?: defaultResponse
    }

    /** Reset sent request history between test cases */
    fun reset() = sentRequests.clear()
}
