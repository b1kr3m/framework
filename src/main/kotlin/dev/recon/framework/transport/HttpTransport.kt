package dev.recon.framework.transport

import dev.recon.framework.core.model.HttpRequest
import dev.recon.framework.core.model.HttpResponse

/**
 * Abstraction over HTTP request execution.
 *
 * WHY AN INTERFACE?
 * - Modules must never know HOW requests are sent
 * - In Burp: uses Burp's HTTP engine (handles proxies, auth, TLS)
 * - In tests: use a mock transport that returns predetermined responses
 * - Future: raw socket transport for HTTP smuggling, CLI transport for automation
 *
 * WHY NOT JUST USE OkHttp/Apache HttpClient?
 * - Burp's HTTP engine respects Burp's proxy settings, session handling rules,
 *   and scope — you lose all of that with a standalone client
 * - For Burp-based testing, Burp IS the HTTP engine
 *
 * FUTURE CONSIDERATION:
 * - May need async variant (suspend fun) for parallel testing
 * - May need batch sending for efficiency
 * - Keep this simple for now — add when needed (YAGNI)
 */
interface HttpTransport {
    /**
     * Send a request and return the response.
     *
     * Implementations must:
     * - Respect rawBytes if present (send verbatim)
     * - Measure response time accurately
     * - NOT modify the request (treat as read-only)
     * - Handle errors gracefully (return error response, don't throw)
     */
    fun send(request: HttpRequest): HttpResponse

    /**
     * Optional: human-readable name for logging.
     */
    val name: String get() = this::class.simpleName ?: "UnknownTransport"
}
