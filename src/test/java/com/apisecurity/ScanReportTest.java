package com.apisecurity;

import com.apisecurity.report.Finding;
import com.apisecurity.report.ScanReport;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

public class ScanReportTest {

    @Test
    void riskScoreIsCalculatedCorrectly() {
        ScanReport report = new ScanReport("https://example.com");

        report.addFinding(new Finding(
                "Missing Auth", true, "HIGH", "OWASP API2"
        ));
        report.addFinding(new Finding(
                "Headers", true, "MEDIUM", "OWASP API7"
        ));
        report.addFinding(new Finding(
                "JWT", false, "INFO", "OWASP API2"
        ));

        int score = report.getNormalizedRiskScore();

        assertTrue(score > 0);
        assertTrue(score <= 100);
    }

    @Test
    void riskLevelIsDerivedCorrectly() {
        ScanReport report = new ScanReport("https://example.com");

        report.addFinding(new Finding(
                "Critical Issue", true, "HIGH", "OWASP API1"
        ));

        assertEquals("CRITICAL", report.getRiskLevel());
    }
}
