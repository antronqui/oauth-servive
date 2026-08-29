package com.example.auth.integration;

import org.springframework.context.annotation.Profile;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * Minimal controller used only in integration tests to provide a protected endpoint.
 * Active only under the "test" profile to avoid polluting production context.
 */
@RestController
@RequestMapping("/api")
@Profile("test")
public class TestController {

    @GetMapping("/test")
    public ResponseEntity<String> protectedEndpoint() {
        return ResponseEntity.ok("OK");
    }
}
