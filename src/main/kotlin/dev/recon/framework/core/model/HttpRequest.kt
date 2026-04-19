package dev.recon.framework.core.model

/**
 * Framework-internal HTTP request representation.
 *
 * WHY NOT USE BURP'S HttpRequest DIRECTLY?
 * - Burp's type is tied to Burp's runtime (can't unit test without Burp)
 * - Can't serialize for logging/replay
 * - Can't swap transports (CLI, raw socket, etc.)
 *
 * WHY IMMUTABLE (data class + val)?
 * - Mutations create new instances via copy() — original always preserved
 * - Multiple mutation branches can safely share the same base request
 * - No subtle bugs from shared mutable state
 *
 * WHY rawBytes?
 * - Some security tests depend on malformed requests (bad Content-Length,
 *   HTTP smuggling payloads, etc.) that structured fields can't represent
 * - If rawBytes is set, transport should send it verbatim
 * - Structured fields (method, path, headers, body) are for normal operations
 */
data class HttpRequest(
    val method: String = "GET",
    val path: String = "/",
    val httpVersion: String = "HTTP/1.1",
    val headers: List<HttpHeader> = emptyList(),
    val body: ByteArray? = null,

    // For smuggling / malformed request testing — overrides structured fields
    val rawBytes: ByteArray? = null,

    // Metadata — not sent over the wire, used for logging and module context
    val metadata: Map<String, String> = emptyMap()
) {
    /**
     * Get the first header matching this name (case-insensitive).
     */
    fun header(name: String): String? =
        headers.firstOrNull { it.name.equals(name, ignoreCase = true) }?.value

    /**
     * Get all headers matching this name (case-insensitive).
     * Critical for duplicate-header testing.
     */
    fun headers(name: String): List<String> =
        headers.filter { it.name.equals(name, ignoreCase = true) }.map { it.value }

    /**
     * Create a copy with an additional header.
     * Does NOT deduplicate — intentional for duplicate header testing.
     */
    fun withHeader(name: String, value: String): HttpRequest =
        copy(headers = headers + HttpHeader(name, value))

    /**
     * Create a copy with a replaced header (first match, case-insensitive).
     */
    fun withReplacedHeader(name: String, value: String): HttpRequest {
        val updated = headers.toMutableList()
        val index = updated.indexOfFirst { it.name.equals(name, ignoreCase = true) }
        if (index >= 0) {
            updated[index] = HttpHeader(name, value)
        } else {
            updated.add(HttpHeader(name, value))
        }
        return copy(headers = updated)
    }

    /**
     * Create a copy with metadata added.
     */
    fun withMetadata(key: String, value: String): HttpRequest =
        copy(metadata = metadata + (key to value))

    // data class equals/hashCode don't handle ByteArray well — override
    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is HttpRequest) return false
        return method == other.method &&
                path == other.path &&
                httpVersion == other.httpVersion &&
                headers == other.headers &&
                body.contentEquals(other.body) &&
                rawBytes.contentEquals(other.rawBytes) &&
                metadata == other.metadata
    }

    override fun hashCode(): Int {
        var result = method.hashCode()
        result = 31 * result + path.hashCode()
        result = 31 * result + httpVersion.hashCode()
        result = 31 * result + headers.hashCode()
        result = 31 * result + (body?.contentHashCode() ?: 0)
        result = 31 * result + (rawBytes?.contentHashCode() ?: 0)
        result = 31 * result + metadata.hashCode()
        return result
    }

    override fun toString(): String =
        "HttpRequest($method $path, headers=${headers.size}, body=${body?.size ?: 0} bytes)"
}

/**
 * Simple header pair. Separate class (not Pair) for clarity and extensibility.
 */
data class HttpHeader(
    val name: String,
    val value: String
) {
    override fun toString(): String = "$name: $value"
}

// Extension to help with null-safe ByteArray comparison
private fun ByteArray?.contentEquals(other: ByteArray?): Boolean {
    if (this === other) return true
    if (this == null || other == null) return false
    return this.contentEquals(other)
}

private fun ByteArray?.contentHashCode(): Int = this?.contentHashCode() ?: 0
