package burp.jwt.harvester;

import java.util.List;

/**
 * Immutable snapshot of one captured JWT token.
 * All fields are set at capture time and never mutated.
 */
public record JwtRecord(
        String timestamp,
        String project,
        String host,
        String tool,
        String algorithm,
        String source,      // "request" | "response"
        String location,    // "header"  | "body"
        List<String> flags,
        String token,
        String headerJson,
        String payloadJson
) {}
