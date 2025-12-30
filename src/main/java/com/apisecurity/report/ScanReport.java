package com.apisecurity.report;

import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.List;

public class ScanReport {

    private static final String SCHEMA_VERSION = "1.0";
private static final String SCANNER_VERSION = "1.0.0";

    private final String target;
    private final LocalDateTime timestamp;
    private final List<Finding> findings = new ArrayList<>();

    public ScanReport(String target) {
        this.target = target;
        this.timestamp = LocalDateTime.now();
    }

    public void addFinding(Finding finding) {
        findings.add(finding);
    }

    /**
     * Calculates total risk score based on severity weights.
     */
    public int calculateRiskScore() {
        int score = 0;

        for (Finding f : findings) {
            if (!f.isVulnerable()) continue;

            switch (f.getSeverity()) {
                case "HIGH" -> score += 30;
                case "MEDIUM" -> score += 15;
                case "LOW" -> score += 5;
            }
        }
        return score;
    }
    public int getMaxPossibleScore() {
    return findings.size() * 30;
}

public int getNormalizedRiskScore() {
    int max = getMaxPossibleScore();
    if (max == 0) return 0;

    return (int) Math.round(
            (calculateRiskScore() / (double) max) * 100
    );
}

public String getRiskLevel() {
    int score = getNormalizedRiskScore();

    if (score >= 75) return "CRITICAL";
    if (score >= 50) return "HIGH";
    if (score >= 25) return "MEDIUM";
    return "LOW";
}
public String getTarget() {
    return target;
}

public List<Finding> getFindings() {
    return findings;
}


    /**
 * Derives overall risk level from aggregated risk score.
 */


    /**
     * Serializes the scan report into JSON.
     */
    public String toJson() {
        StringBuilder json = new StringBuilder();
        json.append("{\n");
        json.append("  \"schemaVersion\": \"").append(SCHEMA_VERSION).append("\",\n");
        json.append("  \"scannerVersion\": \"").append(SCANNER_VERSION).append("\",\n");
        json.append("  \"target\": \"").append(target).append("\",\n");
        json.append("  \"timestamp\": \"").append(timestamp).append("\",\n");
        json.append("  \"riskScore\": ").append(getNormalizedRiskScore()).append(",\n");
        json.append("  \"riskLevel\": \"").append(getRiskLevel()).append("\",\n");
        json.append("  \"findings\": [\n");

        for (int i = 0; i < findings.size(); i++) {
            Finding f = findings.get(i);
            json.append("    {\n");
            json.append("      \"check\": \"").append(f.getCheck()).append("\",\n");
            json.append("      \"vulnerable\": ").append(f.isVulnerable()).append(",\n");
            json.append("      \"severity\": \"").append(f.getSeverity()).append("\",\n");
            json.append("      \"owasp\": \"").append(f.getOwaspCategory()).append("\"\n");
            json.append("    }");

            if (i < findings.size() - 1) json.append(",");
            json.append("\n");
        }

        json.append("  ]\n");
        json.append("}");
        return json.toString();
    }
}
