package com.ranga.security.controller;

import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/api/test")
public class TestController {

    // 👤 USER or ADMIN
    @GetMapping("/hello")
    @PreAuthorize("hasRole('USER')")
    public String hello(Authentication authentication) {
        return "Hello USER " + authentication.getName();
    }

    // 👑 ADMIN ONLY
    @GetMapping("/admin")
    @PreAuthorize("hasRole('ADMIN')")
    public String admin(Authentication authentication) {
        return "Hello ADMIN " + authentication.getName();
    }
}