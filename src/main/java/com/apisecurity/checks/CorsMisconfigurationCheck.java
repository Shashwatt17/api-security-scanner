package com.apisecurity.checks;

import java.util.List;
import java.util.Map;

import com.apisecurity.http.HttpResponseData;
import com.apisecurity.report.Finding;

public class CorsMisconfigurationCheck implements SecurityCheck {

    @Override
    public String getName() {
        return "CORS Misconfiguration";
    }

    @Override
    public String getOwaspCategory() {
        return "OWASP API8: Security Misconfiguration";
    }

    @Override
    public Finding run(HttpResponseData response) {

        Map<String, List<String>> headers = response.getHeaders();

        boolean vulnerable =
                headers.containsKey("access-control-allow-origin") &&
                headers.get("access-control-allow-origin").contains("*");

        return new Finding(
                getName(),
                vulnerable,
                "MEDIUM",
                getOwaspCategory()
        );
    }
}
