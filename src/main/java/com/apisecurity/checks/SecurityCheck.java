package com.apisecurity.checks;

import com.apisecurity.http.HttpResponseData;
import com.apisecurity.report.Finding;

/**
 * Base interface for all security checks.
 * Each check is a pluggable module mapped to OWASP API Top 10.
 */
public interface SecurityCheck {

    /**
     * Human-readable name of the check.
     */
    String getName();

    /**
     * OWASP API Top 10 category mapping.
     */
    String getOwaspCategory();

    /**
     * Executes the security check.
     */
    Finding run(HttpResponseData response);
}
