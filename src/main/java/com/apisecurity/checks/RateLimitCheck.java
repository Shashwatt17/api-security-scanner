package com.apisecurity.checks;

import java.util.ArrayList;
import java.util.List;

import com.apisecurity.http.HttpClientService;
import com.apisecurity.http.HttpResponseData;
import com.apisecurity.report.Finding;

/**
 * Detects missing or weak rate limiting.
 * OWASP API4: Lack of Resources & Rate Limiting.
 */
public class RateLimitCheck implements SecurityCheck {

    private final HttpClientService httpClient;
    private final String url;

    public RateLimitCheck(HttpClientService httpClient, String url) {
        this.httpClient = httpClient;
        this.url = url;
    }

    @Override
    public String getName() {
        return "Rate Limit Test";
    }

    @Override
    public Finding run(HttpResponseData initialResponse) {

        try {
            int totalRequests = 10;
            List<Integer> statusCodes = new ArrayList<>();

            for (int i = 0; i < totalRequests; i++) {
                HttpResponseData response = httpClient.sendGet(url);
                statusCodes.add(response.getStatusCode());
            }

            boolean throttled =
                    statusCodes.stream().anyMatch(code -> code == 429);

            boolean vulnerable = !throttled;

            return new Finding(
                    getName(),
                    vulnerable,
                    vulnerable ? "HIGH" : "LOW"
            );

        } catch (Exception e) {
            return new Finding(getName(), false, "INFO");
        }
    }
}
