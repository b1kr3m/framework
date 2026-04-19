package dev.recon.framework.core.module

import dev.recon.framework.core.context.FrameworkContext
import dev.recon.framework.core.model.Finding
import dev.recon.framework.core.model.HttpRequest

/**
 * The central abstraction for all security testing logic.
 *
 * Each module = one research idea, one technique family, one area of testing.
 *
 * WHY THIS INTERFACE SHAPE?
 *
 * 1. `name` + `description` — Modules are self-documenting. When you have 50+
 *    modules, you need to know what each one does without reading source code.
 *
 * 2. `run(request, context)` returns `List<Finding>` — not void, not Boolean.
 *    Findings are structured data that the engine collects, logs, and can analyze
 *    across modules. Returning a list (not a single finding) because one module
 *    may test multiple techniques and find multiple issues.
 *
 * 3. `context: FrameworkContext` — provides access to transport, logging, and
 *    shared services WITHOUT passing 5 parameters. If you need a new service,
 *    add it to FrameworkContext — module signatures don't change.
 *
 * 4. `isApplicable(request)` — optional pre-check. Some modules only make sense
 *    for POST requests, or requests with certain headers. Lets the engine skip
 *    irrelevant modules without running them.
 *
 * WHAT A MODULE SHOULD DO:
 * 1. Send the original request to get a baseline response
 * 2. Generate mutations (using MutationStrategy implementations)
 * 3. Send each mutated request
 * 4. Compare mutated responses vs baseline (using Analyzers)
 * 5. Return findings for any anomalies detected
 *
 * WHAT A MODULE SHOULD NOT DO:
 * - Import Burp classes
 * - Manage its own HTTP client
 * - Write directly to stdout/files (use context.logger)
 */
interface TestingModule {
    /** Unique identifier for this module. Use kebab-case: "waf-bypass", "header-injection" */
    val id: String

    /** Human-readable name */
    val name: String

    /** What this module tests and why */
    val description: String

    /** Category for organization: "waf", "injection", "access-control", etc. */
    val category: String

    /**
     * Quick check: should this module run against this request?
     * Default: yes, always run.
     *
     * Override to skip — e.g., a body-mutation module shouldn't run on GET requests.
     */
    fun isApplicable(request: HttpRequest): Boolean = true

    /**
     * Execute the module's testing logic.
     *
     * @param request The original request captured from Burp
     * @param context Shared framework services (transport, logger, analyzers)
     * @return List of findings (empty if nothing interesting detected)
     */
    fun run(request: HttpRequest, context: FrameworkContext): List<Finding>
}
