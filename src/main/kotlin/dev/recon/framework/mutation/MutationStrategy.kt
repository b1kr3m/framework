package dev.recon.framework.mutation

import dev.recon.framework.core.model.HttpRequest

/**
 * A single, focused mutation operation on an HTTP request.
 *
 * WHY STRATEGY PATTERN HERE?
 *
 * Mutations are the atomic building blocks of security testing. By making each
 * mutation a separate strategy, you get:
 *
 * 1. REUSABILITY — "Add duplicate header" is useful in WAF bypass, parser confusion,
 *    AND access control testing. Write once, use everywhere.
 *
 * 2. COMPOSABILITY — Chain strategies: encode → duplicate → reorder.
 *    Each strategy is a pure function: request → list of mutated requests.
 *
 * 3. TESTABILITY — Each strategy can be unit tested in isolation.
 *
 * WHY RETURN List<MutatedRequest> INSTEAD OF List<HttpRequest>?
 * - Each mutation needs a description ("duplicated Host header with different value")
 * - The description is used in findings and logs to explain WHAT was changed
 * - Without it, you'd see "request caused anomaly" but not WHY
 */
interface MutationStrategy {
    /** Human-readable name of this strategy */
    val name: String

    /** What this mutation does, for logging and findings */
    val description: String

    /**
     * Apply this mutation to the given request.
     *
     * @param request The original (or previously mutated) request
     * @return List of mutated variants. May return multiple variants
     *         (e.g., encoding strategy returns URL-encoded, double-encoded, unicode variants)
     */
    fun mutate(request: HttpRequest): List<MutatedRequest>
}

/**
 * A request paired with a description of what mutation produced it.
 *
 * The label is critical for debugging and learning. When you see a finding,
 * you need to know exactly which mutation triggered it.
 */
data class MutatedRequest(
    val request: HttpRequest,
    val strategyName: String,
    val mutationLabel: String  // e.g., "Duplicated Host header: original=example.com, injected=evil.com"
)
