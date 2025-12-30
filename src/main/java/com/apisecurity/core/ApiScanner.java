package com.apisecurity.core;

import java.nio.file.Files;
import java.nio.file.Path;

import com.apisecurity.checks.CheckRegistry;
import com.apisecurity.checks.SecurityCheck;
import com.apisecurity.http.HttpClientService;
import com.apisecurity.http.HttpResponseData;
import com.apisecurity.report.Finding;
import com.apisecurity.report.ScanReport;

public class ApiScanner {

    private final String jwt;
    private final boolean rateTest;

    public ApiScanner(String jwt, boolean rateTest) {
        this.jwt = jwt;
        this.rateTest = rateTest;
    }

    public ScanReport scan(String url) throws Exception {

        System.out.println("Starting API Security Scan");
        System.out.println("Target: " + url);
        System.out.println("----------------------------------");

        HttpClientService httpClient = new HttpClientService();
        HttpResponseData response = httpClient.sendGet(url);

        ScanReport report = new ScanReport(url);

        for (SecurityCheck check : CheckRegistry.loadChecks()) {
            Finding finding = check.run(response);
            report.addFinding(finding);
            System.out.println(check.getName() + ": " + finding.isVulnerable());
        }

        Files.writeString(Path.of("scan-report.json"), report.toJson());
        System.out.println("\nReport saved to scan-report.json");

        return report;
    }
}
