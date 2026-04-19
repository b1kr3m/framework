package dev.recon.framework.mutation.strategies

import dev.recon.framework.core.model.HttpRequest
import dev.recon.framework.mutation.MutatedRequest
import dev.recon.framework.mutation.MutationStrategy

/**
 * Applies various encoding transformations to the request path.
 *
 * WHY ENCODING MATTERS FOR WAF BYPASS:
 * WAFs typically normalize/decode input before matching against rules.
 * If the WAF only decodes once but the backend decodes twice, you can
 * bypass the WAF with double-encoding.
 *
 * TECHNIQUES:
 * 1. URL encoding of path separators (%2f for /)
 * 2. Double URL encoding (%252f for /)
 * 3. Unicode/overlong UTF-8 encoding
 * 4. Mixed case in hex encoding (%2F vs %2f)
 * 5. Path traversal normalization bypass (/./ and /../)
 *
 * FUTURE ADDITIONS:
 * - Unicode normalization bypasses
 * - Overlong UTF-8 sequences
 * - Backtick and null byte injection
 */
class EncodingStrategy : MutationStrategy {
    override val name = "Encoding"
    override val description = "Applies encoding variations to bypass WAF pattern matching"

    override fun mutate(request: HttpRequest): List<MutatedRequest> {
        val mutations = mutableListOf<MutatedRequest>()
        val path = request.path

        // 1. URL-encode path segments (not the slashes)
        urlEncodedPath(request, path)?.let { mutations.add(it) }

        // 2. Double URL-encode
        doubleEncodedPath(request, path)?.let { mutations.add(it) }

        // 3. Path with redundant traversals
        pathTraversalVariants(request, path).let { mutations.addAll(it) }

        // 4. Mixed case hex encoding
        mixedCaseEncoding(request, path)?.let { mutations.add(it) }

        // 5. Null byte injection in path
        nullByteVariant(request, path)?.let { mutations.add(it) }

        return mutations
    }

    private fun urlEncodedPath(request: HttpRequest, path: String): MutatedRequest? {
        if (path.indexOf("/", 1) < 0) return null

        // Encode slashes after the first one
        val encoded = "/" + path.substring(1).replace("/", "%2f")
        if (encoded == path) return null

        return MutatedRequest(
            request = request.copy(path = encoded).withMetadata("mutation", "url_encode_path"),
            strategyName = name,
            mutationLabel = "URL-encoded path separators: $path → $encoded"
        )
    }

    private fun doubleEncodedPath(request: HttpRequest, path: String): MutatedRequest? {
        if (path.indexOf("/", 1) < 0) return null

        val encoded = "/" + path.substring(1).replace("/", "%252f")
        return MutatedRequest(
            request = request.copy(path = encoded).withMetadata("mutation", "double_encode_path"),
            strategyName = name,
            mutationLabel = "Double URL-encoded path: $path → $encoded"
        )
    }

    private fun pathTraversalVariants(request: HttpRequest, path: String): List<MutatedRequest> {
        val variants = mutableListOf<MutatedRequest>()

        // Insert /./ (should resolve to same path but may confuse WAF)
        val dotSlash = path.replaceFirst("/", "/./")
        if (dotSlash != path) {
            variants.add(
                MutatedRequest(
                    request = request.copy(path = dotSlash).withMetadata("mutation", "dot_path"),
                    strategyName = name,
                    mutationLabel = "Dot-segment insertion: $path → $dotSlash"
                )
            )
        }

        // Add trailing dot
        variants.add(
            MutatedRequest(
                request = request.copy(path = "$path.").withMetadata("mutation", "trailing_dot"),
                strategyName = name,
                mutationLabel = "Trailing dot: $path → $path."
            )
        )

        return variants
    }

    private fun mixedCaseEncoding(request: HttpRequest, path: String): MutatedRequest? {
        if (path.indexOf("/", 1) < 0) return null

        // Use uppercase hex for encoded chars (%2F instead of %2f)
        val encoded = "/" + path.substring(1).replace("/", "%2F")
        return MutatedRequest(
            request = request.copy(path = encoded).withMetadata("mutation", "mixed_case_hex"),
            strategyName = name,
            mutationLabel = "Mixed-case hex encoding: $path → $encoded"
        )
    }

    private fun nullByteVariant(request: HttpRequest, path: String): MutatedRequest? {
        val nullPath = "$path%00"
        return MutatedRequest(
            request = request.copy(path = nullPath).withMetadata("mutation", "null_byte"),
            strategyName = name,
            mutationLabel = "Null byte appended: $path → $nullPath"
        )
    }
}
