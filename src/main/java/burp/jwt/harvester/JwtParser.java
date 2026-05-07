package burp.jwt.harvester;

import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.Optional;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Stateless JWT parsing utilities.
 *
 * <p>Zero external dependencies: uses only the JDK standard library.
 * JSON field extraction relies on simple regex patterns that are sufficient
 * for the flat, compact JSON objects found in JWT headers and payloads.
 */
public final class JwtParser {

    /**
     * Parsed representation of a single JWT.
     *
     * @param token       full raw token (eyJ…)
     * @param headerJson  decoded header JSON string
     * @param payloadJson decoded payload JSON string
     * @param signature   third segment (may be empty for alg:none)
     * @param alg         value of the "alg" header field, upper-cased
     */
    public record Parsed(
            String token,
            String headerJson,
            String payloadJson,
            String signature,
            String alg
    ) {}

    // Header and payload both start with eyJ (base64url of '{"').
    // Negative look-around prevents matching mid-blob characters.
    private static final Pattern JWT_PATTERN = Pattern.compile(
            "(?<![A-Za-z0-9_\\-])" +
            "(eyJ[A-Za-z0-9_\\-]+" +
            "\\.[A-Za-z0-9_\\-]+" +
            "\\.[A-Za-z0-9_\\-]*)" +
            "(?![A-Za-z0-9_\\-])"
    );

    private static final Pattern ALG_PATTERN =
            Pattern.compile("\"alg\"\\s*:\\s*\"([^\"]+)\"");
    private static final Pattern EXP_PATTERN =
            Pattern.compile("\"exp\"\\s*:\\s*(\\d+)");

    private JwtParser() {}

    // ----------------------------------------------------------------- find

    /** Find and parse every JWT token in {@code text}. Invalid candidates are silently skipped. */
    public static List<Parsed> findAll(String text) {
        if (text == null || text.isEmpty()) return List.of();
        List<Parsed> result = new ArrayList<>();
        Matcher m = JWT_PATTERN.matcher(text);
        while (m.find()) {
            parse(m.group(1)).ifPresent(result::add);
        }
        return result;
    }

    // --------------------------------------------------------------- parse

    /**
     * Parse a single JWT string.
     *
     * @return {@code Optional.empty()} if the token is structurally invalid or not JSON.
     */
    public static Optional<Parsed> parse(String token) {
        String[] parts = token.split("\\.", -1);
        if (parts.length != 3) return Optional.empty();

        try {
            String headerJson  = new String(b64urlDecode(parts[0]), StandardCharsets.UTF_8);
            String payloadJson = new String(b64urlDecode(parts[1]), StandardCharsets.UTF_8);

            // Both segments must be JSON objects
            if (!headerJson.trim().startsWith("{") || !payloadJson.trim().startsWith("{")) {
                return Optional.empty();
            }

            Matcher algMatcher = ALG_PATTERN.matcher(headerJson);
            String  alg        = algMatcher.find()
                    ? algMatcher.group(1).toUpperCase()
                    : "UNKNOWN";

            return Optional.of(new Parsed(token, headerJson, payloadJson, parts[2], alg));
        } catch (Exception e) {
            return Optional.empty();
        }
    }

    // ------------------------------------------------------------- flags

    /**
     * Return a list of notable flag strings for a parsed JWT.
     *
     * <ul>
     *   <li>{@code none_algorithm} — alg is "none" or unknown</li>
     *   <li>{@code symmetric}      — HS* algorithm; secret may be brute-forced</li>
     *   <li>{@code expired}        — exp claim is in the past</li>
     *   <li>{@code no_exp}         — no exp claim; token never expires</li>
     * </ul>
     */
    public static List<String> detectFlags(String alg, String payloadJson) {
        List<String> flags = new ArrayList<>();

        if (alg.equals("NONE") || alg.equals("UNKNOWN") || alg.isEmpty()) {
            flags.add("none_algorithm");
        }
        if (alg.startsWith("HS")) {
            flags.add("symmetric");
        }

        Matcher expMatcher = EXP_PATTERN.matcher(payloadJson);
        if (!expMatcher.find()) {
            flags.add("no_exp");
        } else {
            long exp = Long.parseLong(expMatcher.group(1));
            if (exp < Instant.now().getEpochSecond()) {
                flags.add("expired");
            }
        }

        return flags;
    }

    // --------------------------------------------------------- pretty print

    /** Human-readable decoded representation of a JWT for display in the UI. */
    public static String prettyPrint(String headerJson, String payloadJson) {
        return "=== HEADER ===\n"  + prettyJson(headerJson) +
               "\n\n=== PAYLOAD ===\n" + prettyJson(payloadJson);
    }

    // ----------------------------------------------------------- internals

    private static byte[] b64urlDecode(String segment) {
        int pad    = segment.length() % 4;
        String padded = pad > 0 ? segment + "=".repeat(4 - pad) : segment;
        return Base64.getUrlDecoder().decode(padded);
    }

    /**
     * Minimal JSON pretty-printer.
     * Correctly handles strings (including escaped characters) and skips
     * all original whitespace so compact and pre-formatted JSON both look the same.
     */
    private static String prettyJson(String json) {
        StringBuilder sb    = new StringBuilder();
        int           depth = 0;
        boolean       inStr = false;

        for (int i = 0; i < json.length(); i++) {
            char c = json.charAt(i);

            // Handle escape sequences inside strings
            if (c == '\\' && inStr) {
                sb.append(c);
                if (i + 1 < json.length()) sb.append(json.charAt(++i));
                continue;
            }

            if (c == '"') {
                inStr = !inStr;
                sb.append(c);
                continue;
            }

            if (inStr) {
                sb.append(c);
                continue;
            }

            // Structural characters outside strings
            switch (c) {
                case '{', '[' -> sb.append(c).append('\n').append("  ".repeat(++depth));
                case '}', ']' -> sb.append('\n').append("  ".repeat(--depth)).append(c);
                case ','      -> sb.append(c).append('\n').append("  ".repeat(depth));
                case ':'      -> sb.append(": ");
                case ' ', '\t', '\n', '\r' -> { /* skip original whitespace */ }
                default       -> sb.append(c);
            }
        }

        return sb.toString();
    }
}
