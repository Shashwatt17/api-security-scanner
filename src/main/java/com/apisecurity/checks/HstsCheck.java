package com.apisecurity.checks;

import java.util.List;
import java.util.Map;

import com.apisecurity.http.HttpResponseData;
import com.apisecurity.report.Finding;

public class HstsCheck implements SecurityCheck {

    @Override
    public String getName() {
        return "HSTS Header Missing";
    }

    @Override
    public String getOwaspCategory() {
        return "OWASP API7: Security Misconfiguration";
    }

    @Override
    public Finding run(HttpResponseData response) {

        Map<String, List<String>> headers = response.getHeaders();

        boolean vulnerable = headers.keySet().stream()
                .noneMatch(h -> h.equalsIgnoreCase("strict-transport-security"));

        return new Finding(
                getName(),
                vulnerable,
                "HIGH",
                getOwaspCategory()
        );
    }
}
