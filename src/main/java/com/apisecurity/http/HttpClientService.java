package com.apisecurity.http;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.HashMap;
import java.util.Map;

/**
 * Central HTTP client for the API Security Scanner.
 * Responsible for sending requests and capturing responses.
 */
public class HttpClientService {

    private final HttpClient client;

    public HttpClientService() {
        this.client = HttpClient.newBuilder()
                .connectTimeout(Duration.ofSeconds(10))
                .build();
    }

    /**
     * Sends an HTTP GET request to the given URL with custom headers.
     */
    public HttpResponseData sendGet(String url, Map<String, String> headers) throws Exception {

        HttpRequest.Builder requestBuilder = HttpRequest.newBuilder()
                .uri(URI.create(url))
                .GET()
                .timeout(Duration.ofSeconds(10));

        // Add custom headers if provided
        if (headers != null) {
            headers.forEach(requestBuilder::header);
        }

        HttpRequest request = requestBuilder.build();

        long startTime = System.currentTimeMillis();
        HttpResponse<String> response =
                client.send(request, HttpResponse.BodyHandlers.ofString());
        long endTime = System.currentTimeMillis();

        return new HttpResponseData(
                response.statusCode(),
                response.headers().map(),
                response.body(),
                endTime - startTime
        );
    }

    /**
     * Convenience method for GET requests without custom headers.
     */
    public HttpResponseData sendGet(String url) throws Exception {
        return sendGet(url, new HashMap<>());
    }
}
