package com.apisecurity.report;

public class Finding {

    private final String check;
    private final boolean vulnerable;
    private final String severity;
    private final String owaspCategory;

    public Finding(String check, boolean vulnerable, String severity, String owaspCategory) {
        this.check = check;
        this.vulnerable = vulnerable;
        this.severity = severity;
        this.owaspCategory = owaspCategory;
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

    public String getOwaspCategory() {
        return owaspCategory;
    }
}
