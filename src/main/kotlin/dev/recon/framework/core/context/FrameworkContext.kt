package dev.recon.framework.core.context

import dev.recon.framework.analysis.ResponseAnalyzer
import dev.recon.framework.logging.FrameworkLogger
import dev.recon.framework.transport.HttpTransport

/**
 * Shared services container passed to every module.
 *
 * WHY A CONTEXT OBJECT INSTEAD OF INDIVIDUAL PARAMETERS?
 *
 * If modules took (transport, logger, analyzers) as separate params:
 * - Adding a new service means changing EVERY module's signature
 * - Modules would need 5+ parameters eventually
 *
 * With FrameworkContext:
 * - Add a new service to the context = 0 module signature changes
 * - Clean, single entry point for all shared infrastructure
 *
 * WHY NOT DEPENDENCY INJECTION FRAMEWORK (Dagger, Koin)?
 * - Massive overkill for a Burp extension
 * - Adds compile-time complexity
 * - This simple context pattern achieves the same decoupling
 * - You can always migrate to DI later if the system grows huge
 *
 * FUTURE ADDITIONS (add when needed, not before):
 * - Configuration/settings
 * - Module registry
 * - Shared cache
 * - Rate limiter
 */
class FrameworkContext(
    val transport: HttpTransport,
    val logger: FrameworkLogger,
    val analyzers: List<ResponseAnalyzer> = emptyList()
) {
    /**
     * Convenience: run all registered analyzers on a baseline/mutated pair.
     * Returns only results where anomalies were detected.
     */
    fun analyzeResponses(
        baseline: dev.recon.framework.core.model.HttpResponse,
        mutated: dev.recon.framework.core.model.HttpResponse
    ): List<dev.recon.framework.analysis.AnalysisResult> {
        return analyzers.mapNotNull { analyzer ->
            try {
                analyzer.analyze(baseline, mutated)
            } catch (e: Exception) {
                logger.error("Analyzer:${analyzer.name}", "Analysis failed: ${e.message}", e)
                null
            }
        }.filter { it.anomalyDetected }
    }
}
