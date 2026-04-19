package dev.recon.framework.modules.waf

import dev.recon.framework.core.context.FrameworkContext
import dev.recon.framework.core.model.Finding
import dev.recon.framework.core.model.HttpRequest
import dev.recon.framework.core.model.Severity
import dev.recon.framework.core.module.TestingModule
import dev.recon.framework.mutation.MutatedRequest
import dev.recon.framework.mutation.MutationStrategy
import dev.recon.framework.mutation.strategies.ConflictingHeaderStrategy
import dev.recon.framework.mutation.strategies.DuplicateHeaderStrategy
import dev.recon.framework.mutation.strategies.EncodingStrategy

/**
 * WAF Bypass Testing Module
 *
 * This is your first real module — it demonstrates the complete flow:
 * 1. Get baseline response
 * 2. Generate mutations using strategies
 * 3. Send each mutation
 * 4. Compare against baseline
 * 5. Report findings
 *
 * TECHNIQUES USED:
 * - Duplicate headers (parser discrepancy exploitation)
 * - Encoding variations (WAF normalization bypass)
 * - Conflicting headers (routing/auth confusion)
 *
 * HOW TO ADD NEW TECHNIQUES:
 * 1. Create a new MutationStrategy in mutation/strategies/
 * 2. Add it to the `strategies` list in this module
 * 3. That's it — the module will automatically test it
 *
 * FUTURE IMPROVEMENTS:
 * - Configurable strategy selection
 * - Rate limiting between requests
 * - Smart baseline: send baseline multiple times to account for dynamic content
 * - WAF fingerprinting before testing (adjust strategies based on WAF type)
 */
class WafBypassModule : TestingModule {
    override val id = "waf-bypass"
    override val name = "WAF Bypass"
    override val description = "Tests for Web Application Firewall bypasses using header manipulation, " +
            "encoding variations, and routing confusion techniques"
    override val category = "waf"

    /**
     * Strategies used by this module.
     * ADD NEW STRATEGIES HERE as you learn new techniques.
     */
    private val strategies: List<MutationStrategy> = listOf(
        DuplicateHeaderStrategy(),
        EncodingStrategy(),
        ConflictingHeaderStrategy()
    )

    override fun run(request: HttpRequest, context: FrameworkContext): List<Finding> {
        val findings = mutableListOf<Finding>()

        // Step 1: Establish baseline
        context.logger.info(name, "Sending baseline request: ${request.method} ${request.path}")
        val baseline = context.transport.send(request)
        context.logger.logRequestResponse("baseline", request, baseline, id)
        context.logger.info(name, "Baseline: status=${baseline.statusCode}, length=${baseline.bodyLength}")

        // Step 2: Generate all mutations
        val allMutations = strategies.flatMap { strategy ->
            context.logger.debug(name, "Generating mutations: ${strategy.name}")
            strategy.mutate(request)
        }
        context.logger.info(name, "Generated ${allMutations.size} mutations from ${strategies.size} strategies")

        // Step 3: Send each mutation and analyze
        for ((index, mutation) in allMutations.withIndex()) {
            context.logger.debug(name, "[${index + 1}/${allMutations.size}] ${mutation.mutationLabel}")

            try {
                val mutatedResponse = context.transport.send(mutation.request)
                context.logger.logRequestResponse(
                    "mutation_${mutation.strategyName}",
                    mutation.request,
                    mutatedResponse,
                    id
                )

                // Step 4: Run all analyzers
                val anomalies = context.analyzeResponses(baseline, mutatedResponse)

                // Step 5: Convert anomalies to findings
                if (anomalies.isNotEmpty()) {
                    val maxConfidence = anomalies.maxOf { it.confidence }
                    val severity = when {
                        maxConfidence >= 0.90 -> Severity.HIGH
                        maxConfidence >= 0.70 -> Severity.MEDIUM
                        maxConfidence >= 0.50 -> Severity.LOW
                        else -> Severity.INFO
                    }

                    val evidence = anomalies.associate { it.analyzerName to it.summary }

                    findings.add(
                        Finding(
                            title = "WAF Bypass: ${mutation.strategyName}",
                            severity = severity,
                            confidence = maxConfidence,
                            description = "Anomaly detected using ${mutation.mutationLabel}.\n" +
                                    "Signals: ${anomalies.joinToString("; ") { it.summary }}",
                            moduleName = name,
                            technique = mutation.strategyName,
                            originalRequest = request,
                            mutatedRequest = mutation.request,
                            baselineResponse = baseline,
                            mutatedResponse = mutatedResponse,
                            evidence = evidence
                        )
                    )

                    context.logger.info(
                        name,
                        "⚡ ANOMALY: ${mutation.mutationLabel} → ${anomalies.joinToString("; ") { it.summary }}"
                    )
                }
            } catch (e: Exception) {
                context.logger.error(name, "Failed mutation ${mutation.mutationLabel}: ${e.message}", e)
            }
        }

        return findings
    }
}
