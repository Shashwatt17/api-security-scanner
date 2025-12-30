package com.apisecurity;

import com.apisecurity.core.ApiScanner;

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

        new ApiScanner(jwt, rateTest).scan(url);
    }
}
