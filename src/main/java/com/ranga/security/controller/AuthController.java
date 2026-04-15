package com.ranga.security.controller;

import com.ranga.security.dto.*;
import com.ranga.security.service.AuthService;
import lombok.RequiredArgsConstructor;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;
import org.springframework.security.core.Authentication;

@RestController
@RequestMapping("/api/auth")
@RequiredArgsConstructor
public class AuthController {

    private final AuthService authService;

    // 🔐 Register
    @PostMapping("/register")
    public ResponseEntity<ApiResponse<AuthResponse>> register(@RequestBody RegisterRequest request) {

        AuthResponse response = authService.register(request);

        return ResponseEntity.status(201).body(
            ApiResponse.<AuthResponse>builder()
                .success(true)
                .data(response)
                .message("User registered successfully")
                .build()
        );
    }

    // 🔑 Login
    @PostMapping("/login")
    public ResponseEntity<ApiResponse<AuthResponse>> login(@RequestBody LoginRequest request) {

        AuthResponse response = authService.login(request);

        return ResponseEntity.ok(
            ApiResponse.<AuthResponse>builder()
                .success(true)
                .data(response)
                .message("Login successful")
                .build()
        );
    }

    // Refresh Token
    @PostMapping("/refresh")
    public ResponseEntity<ApiResponse<AuthResponse>> refresh(@RequestParam String refreshToken) {

        AuthResponse response = authService.refreshToken(refreshToken);

        return ResponseEntity.ok(
            ApiResponse.<AuthResponse>builder()
                .success(true)
                .data(response)
                .message("Token refreshed")
                .build()
        );
    }

    @PostMapping("/logout")
    public ResponseEntity<ApiResponse<Void>> logout(Authentication authentication) {

        authService.logout(authentication.getName());

        return ResponseEntity.ok(
            ApiResponse.<Void>builder()
                .success(true)
                .message("Logged out successfully")
                .build()
        );
    }
}