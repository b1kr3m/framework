package dev.recon.framework.mutation.strategies

import dev.recon.framework.core.model.HttpHeader
import dev.recon.framework.core.model.HttpRequest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

class DuplicateHeaderStrategyTest {

    private val strategy = DuplicateHeaderStrategy(
        targetHeader = "Host",
        injectedValues = listOf("localhost", "127.0.0.1")
    )

    private val baseRequest = HttpRequest(
        method = "GET",
        path = "/api/admin",
        headers = listOf(HttpHeader("Host", "example.com"))
    )

    @Test
    fun `generates mutations for each injected value`() {
        val mutations = strategy.mutate(baseRequest)
        // 2 injected values × 2 positions (append/prepend) = 4 mutations
        assertEquals(4, mutations.size)
    }

    @Test
    fun `never modifies original request`() {
        strategy.mutate(baseRequest)
        // Original still has only 1 Host header
        assertEquals(1, baseRequest.headers("Host").size)
        assertEquals("example.com", baseRequest.header("Host"))
    }

    @Test
    fun `appended mutation has original header first`() {
        val mutations = strategy.mutate(baseRequest)
        val appendMutation = mutations.first { it.mutationLabel.contains("Appended") }

        val hostHeaders = appendMutation.request.headers("Host")
        assertEquals(2, hostHeaders.size)
        assertEquals("example.com", hostHeaders[0])   // Original first
        assertEquals("localhost", hostHeaders[1])      // Injected last
    }

    @Test
    fun `prepended mutation has injected header first`() {
        val mutations = strategy.mutate(baseRequest)
        val prependMutation = mutations.first { it.mutationLabel.contains("Prepended") && it.mutationLabel.contains("localhost") }

        val hostHeaders = prependMutation.request.headers("Host")
        assertEquals(2, hostHeaders.size)
        assertEquals("localhost", hostHeaders[0])      // Injected first
        assertEquals("example.com", hostHeaders[1])   // Original last
    }

    @Test
    fun `returns empty list when target header not present`() {
        val requestWithoutHost = HttpRequest(method = "GET", path = "/")
        val mutations = strategy.mutate(requestWithoutHost)
        assertTrue(mutations.isEmpty())
    }

    @Test
    fun `each mutation has a descriptive label`() {
        val mutations = strategy.mutate(baseRequest)
        mutations.forEach { mutation ->
            assertTrue(mutation.mutationLabel.isNotBlank(), "Mutation label should not be blank")
            assertTrue(
                mutation.mutationLabel.contains("Host"),
                "Label should mention the header: ${mutation.mutationLabel}"
            )
        }
    }

    @Test
    fun `strategy name is set on all mutations`() {
        val mutations = strategy.mutate(baseRequest)
        mutations.forEach { mutation ->
            assertEquals("DuplicateHeader", mutation.strategyName)
        }
    }
}
