package com.apisecurity.report;

public class Finding {

    private final String check;
    private final boolean vulnerable;
    private final String severity;

    public Finding(String check, boolean vulnerable, String severity) {
        this.check = check;
        this.vulnerable = vulnerable;
        this.severity = severity;
    }

    public String getCheck() {
        return check;
    }

    public boolean isVulnerable() {
        return vulnerable;
    }

    public String getSeverity() {
        return severity;
    }
}
