package dev.recon.framework.mutation.strategies

import dev.recon.framework.core.model.HttpRequest
import dev.recon.framework.mutation.MutatedRequest
import dev.recon.framework.mutation.MutationStrategy

/**
 * Adds or modifies headers that may confuse WAFs, proxies, or backend servers.
 *
 * WHY CONFLICTING HEADERS?
 * Many architectures have a reverse proxy in front of the application server.
 * Headers like X-Forwarded-For, X-Original-URL, and X-Rewrite-URL may be
 * trusted by the backend but not validated by the WAF.
 *
 * TECHNIQUES:
 * 1. X-Original-URL / X-Rewrite-URL — some frameworks (like Symfony) use these
 *    to determine the actual request path, bypassing front-controller routing
 * 2. X-Forwarded-For / X-Real-IP — may bypass IP-based access controls
 * 3. Content-Type confusion — may change how the body is parsed
 * 4. Transfer-Encoding vs Content-Length — HTTP smuggling foundation
 */
class ConflictingHeaderStrategy : MutationStrategy {
    override val name = "ConflictingHeaders"
    override val description = "Injects headers that may confuse WAF/proxy/backend routing"

    override fun mutate(request: HttpRequest): List<MutatedRequest> {
        val mutations = mutableListOf<MutatedRequest>()
        val path = request.path

        // 1. X-Original-URL bypass (Symfony/IIS)
        mutations.add(
            MutatedRequest(
                request = request.copy(path = "/")
                    .withHeader("X-Original-URL", path)
                    .withMetadata("mutation", "x_original_url"),
                strategyName = name,
                mutationLabel = "X-Original-URL: changed path to / and set X-Original-URL: $path"
            )
        )

        // 2. X-Rewrite-URL bypass
        mutations.add(
            MutatedRequest(
                request = request.copy(path = "/")
                    .withHeader("X-Rewrite-URL", path)
                    .withMetadata("mutation", "x_rewrite_url"),
                strategyName = name,
                mutationLabel = "X-Rewrite-URL: changed path to / and set X-Rewrite-URL: $path"
            )
        )

        // 3. X-Forwarded-For / X-Real-IP spoofing
        val spoofIps = listOf("127.0.0.1", "10.0.0.1", "::1")
        for (ip in spoofIps) {
            mutations.add(
                MutatedRequest(
                    request = request.withHeader("X-Forwarded-For", ip)
                        .withMetadata("mutation", "xff_spoof"),
                    strategyName = name,
                    mutationLabel = "X-Forwarded-For: $ip"
                )
            )
        }

        // 4. X-Custom-IP-Authorization (some internal tools check this)
        mutations.add(
            MutatedRequest(
                request = request.withHeader("X-Custom-IP-Authorization", "127.0.0.1")
                    .withMetadata("mutation", "custom_ip_auth"),
                strategyName = name,
                mutationLabel = "X-Custom-IP-Authorization: 127.0.0.1"
            )
        )

        // 5. Method override headers
        if (request.method == "GET") {
            for (method in listOf("POST", "PUT", "DELETE", "PATCH")) {
                mutations.add(
                    MutatedRequest(
                        request = request.withHeader("X-HTTP-Method-Override", method)
                            .withMetadata("mutation", "method_override"),
                        strategyName = name,
                        mutationLabel = "X-HTTP-Method-Override: $method (actual: GET)"
                    )
                )
            }
        }

        return mutations
    }
}
