package com.apisecurity.http;

import java.util.List;
import java.util.Map;

/**
 * Holds all relevant data returned from an HTTP request.
 * This object will be passed to security checks.
 */
public class HttpResponseData {

    private final int statusCode;
    private final Map<String, List<String>> headers;
    private final String body;
    private final long responseTimeMillis;

    public HttpResponseData(int statusCode,
                            Map<String, List<String>> headers,
                            String body,
                            long responseTimeMillis) {
        this.statusCode = statusCode;
        this.headers = headers;
        this.body = body;
        this.responseTimeMillis = responseTimeMillis;
    }

    public int getStatusCode() {
        return statusCode;
    }

    public Map<String, List<String>> getHeaders() {
        return headers;
    }

    public String getBody() {
        return body;
    }

    public long getResponseTimeMillis() {
        return responseTimeMillis;
    }
}
