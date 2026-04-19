package dev.recon.framework.transport

import dev.recon.framework.core.model.HttpHeader
import dev.recon.framework.core.model.HttpRequest
import dev.recon.framework.core.model.HttpResponse
import burp.api.montoya.MontoyaApi
import burp.api.montoya.http.HttpService
import burp.api.montoya.http.message.requests.HttpRequest as BurpHttpRequest

/**
 * Transport implementation using Burp Suite's HTTP engine via the Montoya API.
 *
 * WHY USE BURP'S ENGINE INSTEAD OF A STANDALONE CLIENT?
 * - Respects Burp's proxy configuration (upstream proxies, SOCKS, etc.)
 * - Honors session handling rules
 * - Works within Burp's scope rules
 * - Handles TLS exactly as Burp does (important for cert pinning testing)
 * - Requests appear in Burp's HTTP history for manual review
 *
 * DESIGN DECISION: This class does THREE things:
 * 1. Convert framework HttpRequest → Burp HttpRequest
 * 2. Send via Burp's api.http().sendRequest()
 * 3. Convert Burp HttpResponse → framework HttpResponse
 *
 * It's an ADAPTER — all conversion logic is here, nowhere else.
 */
class BurpTransport(private val api: MontoyaApi) : HttpTransport {

    override val name: String = "BurpTransport"

    override fun send(request: HttpRequest): HttpResponse {
        val startTime = System.currentTimeMillis()

        return try {
            val burpRequest = toBurpRequest(request)
            val burpResponse = api.http().sendRequest(burpRequest)
            val elapsed = System.currentTimeMillis() - startTime

            fromBurpResponse(burpResponse.response(), elapsed)
        } catch (e: Exception) {
            val elapsed = System.currentTimeMillis() - startTime
            // Return an error response instead of throwing — modules shouldn't crash
            HttpResponse(
                statusCode = 0,
                headers = listOf(HttpHeader("X-Framework-Error", e.message ?: "Unknown error")),
                bodyBytes = "Transport error: ${e.message}".toByteArray(),
                responseTimeMs = elapsed
            )
        }
    }

    /**
     * Convert our framework request to Burp's request type.
     *
     * IMPORTANT: If rawBytes is set, we use it directly (for malformed request testing).
     * Otherwise, we build from structured fields.
     */
    private fun toBurpRequest(request: HttpRequest): BurpHttpRequest {
        val host = request.header("Host") ?: "localhost"
        val isHttps = request.header("X-Framework-Scheme")?.equals("https", ignoreCase = true) ?: true
        val port = if (isHttps) 443 else 80
        val service = HttpService.httpService(host, port, isHttps)

        // If raw bytes are provided, use them verbatim
        request.rawBytes?.let { raw ->
            return BurpHttpRequest.httpRequest(service, raw.toString(Charsets.UTF_8))
        }

        // Build from structured fields — construct the raw HTTP message string
        val rawMessage = buildString {
            append("${request.method} ${request.path} ${request.httpVersion}\r\n")
            request.headers.forEach { append("${it.name}: ${it.value}\r\n") }
            append("\r\n")
            request.body?.let { append(String(it, Charsets.UTF_8)) }
        }

        return BurpHttpRequest.httpRequest(service, rawMessage)
    }

    /**
     * Convert Burp's response to our framework response.
     */
    private fun fromBurpResponse(
        burpResponse: burp.api.montoya.http.message.responses.HttpResponse?,
        elapsedMs: Long
    ): HttpResponse {
        if (burpResponse == null) {
            return HttpResponse(
                statusCode = 0,
                headers = listOf(HttpHeader("X-Framework-Error", "Null response from Burp")),
                bodyBytes = "No response received".toByteArray(),
                responseTimeMs = elapsedMs
            )
        }

        val headers = burpResponse.headers().map { h ->
            HttpHeader(h.name(), h.value())
        }

        return HttpResponse(
            statusCode = burpResponse.statusCode().toInt(),
            headers = headers,
            bodyBytes = burpResponse.body()?.getBytes() ?: ByteArray(0),
            responseTimeMs = elapsedMs
        )
    }
}
