package dev.recon.framework.burp

import burp.api.montoya.BurpExtension
import burp.api.montoya.MontoyaApi
import burp.api.montoya.ui.contextmenu.ContextMenuEvent
import burp.api.montoya.ui.contextmenu.ContextMenuItemsProvider
import dev.recon.framework.analysis.analyzers.BodyLengthAnalyzer
import dev.recon.framework.analysis.analyzers.ContentAnalyzer
import dev.recon.framework.analysis.analyzers.StatusCodeAnalyzer
import dev.recon.framework.analysis.analyzers.TimingAnalyzer
import dev.recon.framework.core.context.FrameworkContext
import dev.recon.framework.core.engine.Engine
import dev.recon.framework.core.model.HttpHeader
import dev.recon.framework.core.model.HttpRequest
import dev.recon.framework.logging.FrameworkLogger
import dev.recon.framework.modules.waf.WafBypassModule
import dev.recon.framework.transport.BurpTransport
import java.awt.Component
import java.io.File
import javax.swing.JMenuItem
import javax.swing.SwingWorker

/**
 * Burp Suite extension entry point using the modern Montoya API.
 *
 * THIS CLASS IS INTENTIONALLY THIN.
 * It does exactly three things:
 * 1. Register the context menu
 * 2. Convert Burp types to framework types
 * 3. Hand off to the Engine
 *
 * NO testing logic. NO mutation logic. NO analysis logic.
 * Those belong in the module system.
 *
 * WHY SwingWorker?
 * - Burp's UI runs on the Event Dispatch Thread (EDT)
 * - HTTP testing is slow (network I/O)
 * - Running on EDT would freeze Burp's UI
 * - SwingWorker runs work in background, reports results on EDT
 */
class FrameworkExtension : BurpExtension {

    private lateinit var api: MontoyaApi
    private lateinit var engine: Engine
    private lateinit var context: FrameworkContext

    override fun initialize(api: MontoyaApi) {
        this.api = api
        api.extension().setName("Recon Framework")

        // Initialize framework components
        val logger = FrameworkLogger(
            outputDir = File(System.getProperty("user.home"), ".recon-framework/logs"),
            debugEnabled = true,
            burpLogger = { msg -> api.logging().logToOutput(msg) }
        )

        val transport = BurpTransport(api)

        val analyzers = listOf(
            StatusCodeAnalyzer(),   // WAF bypass: 403 → 200
            BodyLengthAnalyzer(),   // Content changes: large length diff
            ContentAnalyzer(),      // Keyword signals: WAF blocks, errors
            TimingAnalyzer()        // Blind injection: response delay
        )

        context = FrameworkContext(transport, logger, analyzers)

        // Register all modules here — add new modules to this list as you build them
        val modules = listOf(
            WafBypassModule()
        )

        engine = Engine(modules, context)

        // Register context menu
        api.userInterface().registerContextMenuItemsProvider(FrameworkMenuProvider())

        logger.info("Extension", "Recon Framework loaded — ${modules.size} module(s) registered")
        api.logging().logToOutput("✅ Recon Framework initialized with ${modules.size} module(s)")
    }

    /**
     * Context menu provider — adds "Send to Recon Framework" to right-click menu.
     */
    private inner class FrameworkMenuProvider : ContextMenuItemsProvider {
        override fun provideMenuItems(event: ContextMenuEvent): List<Component> {
            // Only show menu when there are selected requests
            val selectedRequests = event.selectedRequestResponses()
            if (selectedRequests.isEmpty()) return emptyList()

            val menuItem = JMenuItem("Send to Recon Framework (${selectedRequests.size} request(s))")
            menuItem.addActionListener {
                // Run in background to avoid freezing Burp UI
                object : SwingWorker<Unit, Unit>() {
                    override fun doInBackground() {
                        for (reqResp in selectedRequests) {
                            val burpRequest = reqResp.request()
                            val frameworkRequest = convertRequest(burpRequest)

                            context.logger.info(
                                "Extension",
                                "Processing: ${frameworkRequest.method} ${frameworkRequest.path}"
                            )

                            val findings = engine.execute(frameworkRequest)

                            if (findings.isNotEmpty()) {
                                api.logging().logToOutput(
                                    "🔍 ${findings.size} finding(s) for ${frameworkRequest.method} ${frameworkRequest.path}"
                                )
                                findings.forEach { finding ->
                                    api.logging().logToOutput("  ${finding}")
                                }
                            } else {
                                api.logging().logToOutput(
                                    "✓ No findings for ${frameworkRequest.method} ${frameworkRequest.path}"
                                )
                            }
                        }
                    }
                }.execute()
            }

            return listOf(menuItem)
        }
    }

    /**
     * Convert Burp's HttpRequest to our framework's HttpRequest.
     * This is the ONLY place where Burp types are converted.
     */
    private fun convertRequest(
        burpRequest: burp.api.montoya.http.message.requests.HttpRequest
    ): HttpRequest {
        val headers = burpRequest.headers().map { h ->
            HttpHeader(h.name(), h.value())
        }

        val body = burpRequest.body()?.getBytes()
        val hasBody = body != null && body.isNotEmpty()

        return HttpRequest(
            method = burpRequest.method(),
            path = burpRequest.path(),
            httpVersion = burpRequest.httpVersion() ?: "HTTP/1.1",
            headers = headers,
            body = if (hasBody) body else null
        )
    }
}
