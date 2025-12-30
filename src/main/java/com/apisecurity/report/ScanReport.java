package com.apisecurity.report;

import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.List;

public class ScanReport {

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

    public String toJson() {
        StringBuilder json = new StringBuilder();
        json.append("{\n");
        json.append("  \"target\": \"").append(target).append("\",\n");
        json.append("  \"timestamp\": \"").append(timestamp).append("\",\n");
        json.append("  \"findings\": [\n");

        for (int i = 0; i < findings.size(); i++) {
            Finding f = findings.get(i);
            json.append("    {\n");
            json.append("      \"check\": \"").append(f.getCheck()).append("\",\n");
            json.append("      \"vulnerable\": ").append(f.isVulnerable()).append(",\n");
            json.append("      \"severity\": \"").append(f.getSeverity()).append("\"\n");
            json.append("    }");
            if (i < findings.size() - 1) json.append(",");
            json.append("\n");
        }

        json.append("  ]\n");
        json.append("}");
        return json.toString();
    }
}
