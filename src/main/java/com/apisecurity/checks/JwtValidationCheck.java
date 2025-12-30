package com.apisecurity.checks;

import java.util.Base64;

import com.apisecurity.http.HttpResponseData;
import com.apisecurity.report.Finding;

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
    public String getOwaspCategory() {
        return "OWASP API2: Broken Authentication";
    }

    @Override
    public Finding run(HttpResponseData response) {

        if (jwt == null || jwt.isBlank()) {
            return new Finding(
                    getName(),
                    false,
                    "INFO",
                    getOwaspCategory()
            );
        }

        try {
            String[] parts = jwt.split("\\.");

            if (parts.length != 3) {
                return new Finding(
                        getName(),
                        true,
                        "HIGH",
                        getOwaspCategory()
                );
            }

            String headerJson =
                    new String(Base64.getUrlDecoder().decode(parts[0]));
            String payloadJson =
                    new String(Base64.getUrlDecoder().decode(parts[1]));

            boolean vulnerable = false;

            if (headerJson.contains("\"alg\":\"none\"")) {
                vulnerable = true;
            }

            if (!payloadJson.contains("\"exp\"")) {
                vulnerable = true;
            }

            if (!payloadJson.contains("\"sub\"")) {
                vulnerable = true;
            }

            return new Finding(
                    getName(),
                    vulnerable,
                    vulnerable ? "HIGH" : "LOW",
                    getOwaspCategory()
            );

        } catch (Exception e) {
            return new Finding(
                    getName(),
                    true,
                    "HIGH",
                    getOwaspCategory()
            );
        }
    }
}
