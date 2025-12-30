package com.apisecurity.checks;

import com.apisecurity.http.HttpResponseData;
import com.apisecurity.report.Finding;

/**
 * Detects missing authentication on API endpoints.
 * OWASP API2: Broken Authentication.
 */
public class MissingAuthCheck implements SecurityCheck {

    @Override
    public String getName() {
        return "Missing Authentication";
    }

    @Override
    public Finding run(HttpResponseData response) {

        boolean vulnerable = response.getStatusCode() == 200;

        return new Finding(
                getName(),
                vulnerable,
                "HIGH"
        );
    }
}
