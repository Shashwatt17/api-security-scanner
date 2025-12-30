package com.apisecurity;

import com.apisecurity.core.ApiScanner;
import com.apisecurity.report.HtmlReportGenerator;
import com.apisecurity.report.ScanReport;

import java.nio.file.Files;
import java.nio.file.Path;

public class App {

    public static void main(String[] args) throws Exception {

        if (args.length == 0) {
            System.out.println("Usage: java App <API_URL> [JWT_TOKEN] [--rate-test]");
            return;
        }

        String url = args[0];
        String jwt = null;
        boolean rateTest = false;

        for (String arg : args) {
            if (arg.equalsIgnoreCase("--rate-test")) {
                rateTest = true;
            } else if (!arg.equals(url)) {
                jwt = arg;
            }
        }

        ApiScanner scanner = new ApiScanner(jwt, rateTest);
        ScanReport report = scanner.scan(url);

        // Save HTML report
        String html = HtmlReportGenerator.generate(report);
        Files.writeString(Path.of("scan-report.html"), html);
        System.out.println("HTML report saved to scan-report.html");
    }
}
