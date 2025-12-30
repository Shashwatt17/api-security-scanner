package com.apisecurity.checks;

import java.util.ArrayList;
import java.util.List;
import java.util.ServiceLoader;

public final class CheckRegistry {

    private CheckRegistry() {}

    public static List<SecurityCheck> loadChecks() {
        List<SecurityCheck> checks = new ArrayList<>();
        ServiceLoader.load(SecurityCheck.class).forEach(checks::add);
        return checks;
    }
}
