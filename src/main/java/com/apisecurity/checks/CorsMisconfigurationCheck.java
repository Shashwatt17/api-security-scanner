package com.apisecurity.checks;

import java.util.List;
import java.util.Map;

import com.apisecurity.http.HttpResponseData;
import com.apisecurity.report.Finding;

/**
 * Detects insecure CORS configurations.
 * OWASP API8: Security Misconfiguration.
 */
public class CorsMisconfigurationCheck implements SecurityCheck {

    @Override
    public String getName() {
        return "CORS Misconfiguration";
    }

    @Override
    public Finding run(HttpResponseData response) {

        Map<String, List<String>> headers = response.getHeaders();

        String allowOrigin = getHeader(headers, "access-control-allow-origin");
        String allowCredentials = getHeader(headers, "access-control-allow-credentials");

        boolean vulnerable = false;

        // Case 1: Wildcard origin with credentials (HIGH RISK)
        if ("*".equals(allowOrigin) && "true".equalsIgnoreCase(allowCredentials)) {
            vulnerable = true;
        }

        // Case 2: Overly permissive wildcard origin
        if ("*".equals(allowOrigin)) {
            vulnerable = true;
        }

        return new Finding(
                getName(),
                vulnerable,
                "HIGH"
        );
    }

    private String getHeader(Map<String, List<String>> headers, String name) {
        return headers.entrySet().stream()
                .filter(e -> e.getKey().equalsIgnoreCase(name))
                .map(e -> e.getValue().get(0))
                .findFirst()
                .orElse(null);
    }
}
