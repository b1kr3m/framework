package dev.recon.framework.core.model

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

class HttpRequestTest {

    private val base = HttpRequest(
        method = "GET",
        path = "/api/admin",
        headers = listOf(
            HttpHeader("Host", "example.com"),
            HttpHeader("Content-Type", "application/json")
        )
    )

    @Test
    fun `withHeader appends new header without modifying original`() {
        val mutated = base.withHeader("X-Forwarded-For", "127.0.0.1")

        // Original unchanged
        assertNull(base.header("X-Forwarded-For"))
        assertEquals(2, base.headers.size)

        // Mutated has new header
        assertEquals("127.0.0.1", mutated.header("X-Forwarded-For"))
        assertEquals(3, mutated.headers.size)
    }

    @Test
    fun `withHeader creates duplicate when header already exists`() {
        // This is intentional — duplicate header testing is a core technique
        val mutated = base.withHeader("Host", "evil.com")

        val hostHeaders = mutated.headers("Host")
        assertEquals(2, hostHeaders.size)
        assertEquals("example.com", hostHeaders[0])
        assertEquals("evil.com", hostHeaders[1])
    }

    @Test
    fun `withReplacedHeader replaces first matching header`() {
        val mutated = base.withReplacedHeader("Host", "replaced.com")

        assertEquals("replaced.com", mutated.header("Host"))
        assertEquals(2, mutated.headers.size)  // Count unchanged
    }

    @Test
    fun `withReplacedHeader adds header if not present`() {
        val mutated = base.withReplacedHeader("Authorization", "Bearer token123")

        assertEquals("Bearer token123", mutated.header("Authorization"))
        assertEquals(3, mutated.headers.size)
    }

    @Test
    fun `header lookup is case-insensitive`() {
        assertEquals("example.com", base.header("host"))
        assertEquals("example.com", base.header("HOST"))
        assertEquals("example.com", base.header("Host"))
    }

    @Test
    fun `copy preserves immutability for mutation chains`() {
        // Simulates chaining mutations like a module would
        val step1 = base.withHeader("X-Forwarded-For", "127.0.0.1")
        val step2 = step1.withHeader("X-Original-URL", "/admin")
        val step3 = step2.copy(path = "/")

        // All are independent
        assertEquals(2, base.headers.size)
        assertEquals(3, step1.headers.size)
        assertEquals(4, step2.headers.size)
        assertEquals(4, step3.headers.size)
        assertEquals("/api/admin", step2.path)
        assertEquals("/", step3.path)
    }

    @Test
    fun `withMetadata does not affect wire-level fields`() {
        val withMeta = base.withMetadata("mutation", "test-technique")

        assertEquals("GET", withMeta.method)
        assertEquals("/api/admin", withMeta.path)
        assertEquals("test-technique", withMeta.metadata["mutation"])
        // Original has no metadata
        assertTrue(base.metadata.isEmpty())
    }
}
