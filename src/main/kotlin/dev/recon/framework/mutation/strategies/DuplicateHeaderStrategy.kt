package dev.recon.framework.mutation.strategies

import dev.recon.framework.core.model.HttpHeader
import dev.recon.framework.core.model.HttpRequest
import dev.recon.framework.mutation.MutatedRequest
import dev.recon.framework.mutation.MutationStrategy

/**
 * Duplicates a target header with a conflicting value.
 *
 * WHY THIS MATTERS:
 * When a request has two headers with the same name, different servers handle it
 * differently:
 * - Apache uses the LAST occurrence
 * - Nginx uses the FIRST occurrence
 * - IIS concatenates with commas
 * - WAFs may check one, while the backend uses the other
 *
 * This discrepancy is the foundation of many WAF bypasses and request smuggling
 * techniques. If the WAF checks the first Host header but the backend uses the
 * last, you can route to an internal host.
 *
 * TECHNIQUES:
 * 1. Duplicate at end (server might use last)
 * 2. Duplicate at start (server might use first)
 * 3. Multiple duplicates with different values (overwhelm parser)
 */
class DuplicateHeaderStrategy(
    private val targetHeader: String = "Host",
    private val injectedValues: List<String> = listOf("localhost", "127.0.0.1", "internal")
) : MutationStrategy {
    override val name = "DuplicateHeader"
    override val description = "Duplicates $targetHeader header with conflicting values"

    override fun mutate(request: HttpRequest): List<MutatedRequest> {
        val originalValue = request.header(targetHeader) ?: return emptyList()
        val mutations = mutableListOf<MutatedRequest>()

        for (injected in injectedValues) {
            // Append duplicate at end
            val appendedRequest = request.withHeader(targetHeader, injected)
                .withMetadata("mutation", "duplicate_header_append")
            mutations.add(
                MutatedRequest(
                    request = appendedRequest,
                    strategyName = name,
                    mutationLabel = "Appended $targetHeader: $injected (original: $originalValue)"
                )
            )

            // Prepend duplicate at start
            val prependedHeaders = listOf(HttpHeader(targetHeader, injected)) + request.headers
            val prependedRequest = request.copy(headers = prependedHeaders)
                .withMetadata("mutation", "duplicate_header_prepend")
            mutations.add(
                MutatedRequest(
                    request = prependedRequest,
                    strategyName = name,
                    mutationLabel = "Prepended $targetHeader: $injected (original: $originalValue)"
                )
            )
        }

        return mutations
    }
}
