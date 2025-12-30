package com.apisecurity.checks;

import com.apisecurity.http.HttpResponseData;
import com.apisecurity.report.Finding;

public interface SecurityCheck {

    String getName();

    Finding run(HttpResponseData response);
}
