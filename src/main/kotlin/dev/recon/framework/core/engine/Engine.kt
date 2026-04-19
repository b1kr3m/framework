package dev.recon.framework.core.engine

import dev.recon.framework.core.context.FrameworkContext
import dev.recon.framework.core.model.Finding
import dev.recon.framework.core.model.HttpRequest
import dev.recon.framework.core.module.TestingModule

/**
 * The orchestrator — connects requests to modules and collects findings.
 *
 * DESIGN PHILOSOPHY: The engine is intentionally "dumb."
 * - It does NOT decide what to test (modules do)
 * - It does NOT decide how to mutate (strategies do)
 * - It does NOT decide what's interesting (analyzers do)
 *
 * Its only job: iterate modules, pass the request, collect results, handle errors.
 *
 * WHY NOT PARALLEL EXECUTION?
 * - Sequential is simpler to debug (especially for a learner)
 * - Avoids race conditions in logging
 * - Avoids overwhelming the target server
 * - Can add parallelism later via coroutines when you need speed
 *
 * FUTURE EVOLUTION:
 * - Module selection (run only specific modules)
 * - Execution policies (stop on first finding, run all, etc.)
 * - Progress callbacks for UI
 * - Async/coroutine support
 */
class Engine(
    private val modules: List<TestingModule>,
    private val context: FrameworkContext
) {
    /**
     * Run all applicable modules against a request.
     *
     * @param request The original HTTP request from Burp
     * @return All findings from all modules, aggregated
     */
    fun execute(request: HttpRequest): List<Finding> {
        val allFindings = mutableListOf<Finding>()

        context.logger.info("Engine", "=== Starting test run: ${request.method} ${request.path} ===")
        context.logger.info("Engine", "Modules loaded: ${modules.size}")

        for (module in modules) {
            // Check applicability
            if (!module.isApplicable(request)) {
                context.logger.debug("Engine", "Skipping ${module.name} — not applicable")
                continue
            }

            context.logger.info("Engine", "Running module: ${module.name}")

            try {
                val findings = module.run(request, context)
                allFindings.addAll(findings)

                // Record each finding
                findings.forEach { finding ->
                    context.logger.recordFinding(finding)
                }

                context.logger.info(
                    "Engine",
                    "Module ${module.name} completed: ${findings.size} finding(s)"
                )
            } catch (e: Exception) {
                context.logger.error(
                    "Engine",
                    "Module ${module.name} failed with exception: ${e.message}",
                    e
                )
                // Continue with other modules — one failure shouldn't stop the run
            }
        }

        context.logger.info(
            "Engine",
            "=== Test run complete: ${allFindings.size} total finding(s) ==="
        )

        return allFindings
    }

    /**
     * Run a specific module by ID.
     * Useful for targeted testing when you know what you're looking for.
     */
    fun executeModule(moduleId: String, request: HttpRequest): List<Finding> {
        val module = modules.find { it.id == moduleId }
            ?: run {
                context.logger.error("Engine", "Module not found: $moduleId")
                return emptyList()
            }

        context.logger.info("Engine", "Running single module: ${module.name}")

        return try {
            val findings = module.run(request, context)
            findings.forEach { context.logger.recordFinding(it) }
            findings
        } catch (e: Exception) {
            context.logger.error("Engine", "Module ${module.name} failed: ${e.message}", e)
            emptyList()
        }
    }
}
