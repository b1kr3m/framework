package dev.recon.framework.core.model

/**
 * Framework-internal HTTP response representation.
 *
 * WHY store both bodyText AND bodyBytes?
 * - bodyText for analysis (string comparison, regex matching)
 * - bodyBytes for accurate length measurement and binary content
 * - Some responses are binary (images, compressed) where bodyText is meaningless
 *
 * WHY responseTimeMs?
 * - Timing differences are a critical signal in security testing
 * - Blind injection detection often relies purely on timing
 * - WAF detection can use response time as a signal
 */
data class HttpResponse(
    val statusCode: Int,
    val headers: List<HttpHeader> = emptyList(),
    val bodyBytes: ByteArray = ByteArray(0),
    val responseTimeMs: Long = 0
) {
    /**
     * Lazily decoded body text. UTF-8 by default.
     */
    val bodyText: String by lazy { String(bodyBytes, Charsets.UTF_8) }

    /**
     * Body length in bytes — the true length, not String.length.
     */
    val bodyLength: Int get() = bodyBytes.size

    /**
     * Get the first header matching this name (case-insensitive).
     */
    fun header(name: String): String? =
        headers.firstOrNull { it.name.equals(name, ignoreCase = true) }?.value

    // ByteArray-aware equals/hashCode
    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is HttpResponse) return false
        return statusCode == other.statusCode &&
                headers == other.headers &&
                bodyBytes.contentEquals(other.bodyBytes) &&
                responseTimeMs == other.responseTimeMs
    }

    override fun hashCode(): Int {
        var result = statusCode
        result = 31 * result + headers.hashCode()
        result = 31 * result + bodyBytes.contentHashCode()
        result = 31 * result + responseTimeMs.hashCode()
        return result
    }

    override fun toString(): String =
        "HttpResponse(status=$statusCode, body=${bodyBytes.size} bytes, time=${responseTimeMs}ms)"
}
