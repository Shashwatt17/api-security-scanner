package com.apisecurity.checks;

import java.util.List;
import java.util.Map;

import com.apisecurity.http.HttpResponseData;
import com.apisecurity.report.Finding;

public class InsecureHeadersCheck implements SecurityCheck {

    private static final List<String> REQUIRED_HEADERS = List.of(
            "Content-Security-Policy",
            "X-Frame-Options",
            "X-Content-Type-Options"
    );

    @Override
    public String getName() {
        return "Insecure HTTP Headers";
    }

    @Override
    public String getOwaspCategory() {
        return "OWASP API7: Security Misconfiguration";
    }

    @Override
    public Finding run(HttpResponseData response) {

        Map<String, List<String>> headers = response.getHeaders();
        boolean vulnerable = false;

        for (String required : REQUIRED_HEADERS) {
            boolean present = headers.keySet().stream()
                    .anyMatch(h -> h.equalsIgnoreCase(required));

            if (!present) {
                vulnerable = true;
                break;
            }
        }

        return new Finding(
                getName(),
                vulnerable,
                "MEDIUM",
                getOwaspCategory()
        );
    }
}
