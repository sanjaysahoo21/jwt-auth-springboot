package org.sanju.firstjwtauth.controller;

import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class TestController {

    @GetMapping("/public")
    public String publicApi() {
        return "Public API - no auth needed";
    }

    @GetMapping("/secure")
    public String secureApi() {
        return "Secure API - requires auth token";
    }

}
