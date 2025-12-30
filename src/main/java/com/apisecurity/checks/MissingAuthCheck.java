package com.apisecurity.checks;

import com.apisecurity.http.HttpResponseData;
import com.apisecurity.report.Finding;

public class MissingAuthCheck implements SecurityCheck {
    
     @Override
    public String getName() {
        return "Missing Authentication";
    }

    @Override
    public String getOwaspCategory() {
        return "OWASP API2: Broken Authentication";
    }

    @Override
    public Finding run(HttpResponseData response) {
        boolean vulnerable = response.getStatusCode() == 200;

        return new Finding(
            "Missing Authentication",
            vulnerable,
            "HIGH",
            "OWASP API2: Broken Authentication"
        );
    }
}
