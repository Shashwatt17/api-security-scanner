package com.apisecurity.report;

public class HtmlReportGenerator {

    public static String generate(ScanReport report) {
        StringBuilder html = new StringBuilder();

        html.append("""
            <!DOCTYPE html>
            <html lang="en">
            <head>
                <meta charset="UTF-8">
                <title>API Security Scan Report</title>
                <style>
                    body { font-family: Arial, sans-serif; margin: 40px; }
                    h1 { color: #333; }
                    .critical { color: darkred; font-weight: bold; }
                    .high { color: red; font-weight: bold; }
                    .medium { color: orange; font-weight: bold; }
                    .low { color: green; font-weight: bold; }
                    table { border-collapse: collapse; width: 100%; margin-top: 20px; }
                    th, td { border: 1px solid #ddd; padding: 8px; }
                    th { background-color: #f4f4f4; }
                </style>
            </head>
            <body>
            """);

        html.append("<h1>API Security Scan Report</h1>");
        html.append("<p><strong>Target:</strong> ").append(report.getTarget()).append("</p>");
        html.append("<p><strong>Risk Score:</strong> ")
            .append(report.getNormalizedRiskScore())
            .append(" / 100</p>");

        String riskClass = report.getRiskLevel().toLowerCase();
        html.append("<p><strong>Risk Level:</strong> ")
            .append("<span class=\"").append(riskClass).append("\">")
            .append(report.getRiskLevel())
            .append("</span></p>");

        html.append("""
            <table>
                <tr>
                    <th>Check</th>
                    <th>Severity</th>
                    <th>OWASP Category</th>
                    <th>Vulnerable</th>
                </tr>
            """);

        for (Finding f : report.getFindings()) {
            html.append("<tr>");
            html.append("<td>").append(f.getCheck()).append("</td>");
            html.append("<td>").append(f.getSeverity()).append("</td>");
            html.append("<td>").append(f.getOwaspCategory()).append("</td>");
            html.append("<td>").append(f.isVulnerable() ? "YES" : "NO").append("</td>");
            html.append("</tr>");
        }

        html.append("""
            </table>
            </body>
            </html>
            """);

        return html.toString();
    }
}
