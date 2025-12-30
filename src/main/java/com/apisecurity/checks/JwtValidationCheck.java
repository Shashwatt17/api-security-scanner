package com.apisecurity.checks;

import java.util.Base64;

import com.apisecurity.http.HttpResponseData;
import com.apisecurity.report.Finding;

/**
 * Performs passive JWT validation checks.
 * OWASP API2: Broken Authentication.
 */
public class JwtValidationCheck implements SecurityCheck {

    private final String jwt;

    public JwtValidationCheck(String jwt) {
        this.jwt = jwt;
    }

    @Override
    public String getName() {
        return "JWT Validation";
    }

    @Override
    public Finding run(HttpResponseData response) {

        if (jwt == null || jwt.isBlank()) {
            return new Finding(getName(), false, "INFO");
        }

        try {
            String[] parts = jwt.split("\\.");

            if (parts.length != 3) {
                return new Finding(getName(), true, "HIGH");
            }

            String headerJson =
                    new String(Base64.getUrlDecoder().decode(parts[0]));
            String payloadJson =
                    new String(Base64.getUrlDecoder().decode(parts[1]));

            boolean vulnerable = false;

            // alg=none check
            if (headerJson.contains("\"alg\":\"none\"")) {
                vulnerable = true;
            }

            // Missing exp claim
            if (!payloadJson.contains("\"exp\"")) {
                vulnerable = true;
            }

            // Missing subject
            if (!payloadJson.contains("\"sub\"")) {
                vulnerable = true;
            }

            return new Finding(
                    getName(),
                    vulnerable,
                    vulnerable ? "HIGH" : "LOW"
            );

        } catch (Exception e) {
            return new Finding(getName(), true, "HIGH");
        }
    }
}
