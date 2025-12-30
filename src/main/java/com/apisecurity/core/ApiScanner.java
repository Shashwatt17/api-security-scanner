package com.apisecurity.core;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

import com.apisecurity.checks.CorsMisconfigurationCheck;
import com.apisecurity.checks.InsecureHeadersCheck;
import com.apisecurity.checks.JwtValidationCheck;
import com.apisecurity.checks.MissingAuthCheck;
import com.apisecurity.checks.RateLimitCheck;
import com.apisecurity.checks.SecurityCheck;
import com.apisecurity.http.HttpClientService;
import com.apisecurity.http.HttpResponseData;
import com.apisecurity.report.Finding;
import com.apisecurity.report.ScanReport;

public class ApiScanner {

    private final HttpClientService httpClient = new HttpClientService();
    private final String jwt;
    private final boolean rateTestEnabled;


    public ApiScanner(String jwt , boolean rateTestEnabled) {
         this.jwt = jwt;
    this.rateTestEnabled = rateTestEnabled;
    }

   private List<SecurityCheck> buildChecks(String url) {

    List<SecurityCheck> checks = new java.util.ArrayList<>();

    checks.add(new MissingAuthCheck());
    checks.add(new InsecureHeadersCheck());
    checks.add(new CorsMisconfigurationCheck());
    checks.add(new JwtValidationCheck(jwt));

    if (rateTestEnabled) {
        checks.add(new RateLimitCheck(httpClient, url));
    }

    return checks;
}

    public void scan(String url) throws Exception {

        System.out.println("Starting API Security Scan");
        System.out.println("Target: " + url);
        System.out.println("----------------------------------");

        HttpResponseData response = httpClient.sendGet(url);

        ScanReport report = new ScanReport(url);

        for (SecurityCheck check : buildChecks(url)) {
            Finding finding = check.run(response);
            report.addFinding(finding);

            System.out.println(
                    finding.getCheck() + ": " + finding.isVulnerable()
            );
        }

        Files.writeString(
                Path.of("scan-report.json"),
                report.toJson()
        );

        System.out.println("\nReport saved to scan-report.json");
    }
}
