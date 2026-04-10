package com.lps.authservice.controller;


import com.lps.authservice.dto.AuthResponse;
import com.lps.authservice.dto.LoginRequest;
import com.lps.authservice.dto.RefreshTokenRequest;
import com.lps.authservice.dto.RegisterRequest;
import com.lps.authservice.service.AuthService;
import jakarta.validation.Valid;
import lombok.RequiredArgsConstructor;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.*;

import java.util.Map;

/**
 * ✅ CONCEPT: Public vs Protected endpoints
 * /api/auth/** → permitAll() in SecurityConfig
 * /api/admin/** → hasRole("ADMIN")
 * /api/user/me → authenticated()
 */
@RestController
@RequestMapping("/api")
@RequiredArgsConstructor
public class AuthController {

    private final AuthService authService;

    // ──────────────────────────────────────────
    // PUBLIC ENDPOINTS (no token needed)
    // ──────────────────────────────────────────

    @PostMapping("/auth/register")
    public ResponseEntity<AuthResponse> register(@Valid @RequestBody RegisterRequest request) {
        return ResponseEntity.ok(authService.register(request));
    }

    @PostMapping("/auth/login")
    public ResponseEntity<AuthResponse> login(@Valid @RequestBody LoginRequest request) {
        return ResponseEntity.ok(authService.login(request));
    }

    @PostMapping("/auth/refresh")
    public ResponseEntity<AuthResponse> refresh(@RequestBody RefreshTokenRequest request) {
        return ResponseEntity.ok(authService.refreshToken(request));
    }

    // ──────────────────────────────────────────
    // AUTHENTICATED ENDPOINTS (any valid token)
    // ──────────────────────────────────────────

    @PostMapping("/auth/logout")
    public ResponseEntity<Map<String, String>> logout(Authentication authentication) {
        authService.logout(authentication.getName());
        return ResponseEntity.ok(Map.of("message", "Logged out successfully"));
    }

    /**
     * ✅ CONCEPT: Authentication object injected by Spring Security
     * After JWT filter sets SecurityContext, Spring injects Authentication
     * automatically into controller methods.
     */
    @GetMapping("/user/me")
    public ResponseEntity<Map<String, Object>> currentUser(Authentication authentication) {
        return ResponseEntity.ok(Map.of(
            "username",   authentication.getName(),
            "roles",      authentication.getAuthorities(),
            "isAuth",     authentication.isAuthenticated()
        ));
    }

    // ──────────────────────────────────────────
    // ROLE-BASED ENDPOINTS
    // ──────────────────────────────────────────

    /**
     * ✅ CONCEPT: @PreAuthorize - Method-Level Security
     * Evaluates SpEL expression BEFORE method execution.
     * hasRole("ADMIN")      → checks for ROLE_ADMIN in authorities
     * hasAuthority(...)     → checks exact string (use for permissions)
     * hasAnyRole(...)       → multiple roles
     * #username == principal.username → parameter-level check
     */
    @GetMapping("/admin/dashboard")
    @PreAuthorize("hasRole('ADMIN')")
    public ResponseEntity<Map<String, String>> adminDashboard() {
        return ResponseEntity.ok(Map.of(
            "message", "Welcome to Admin Dashboard",
            "access", "ADMIN only"
        ));
    }

    @GetMapping("/admin/users")
    @PreAuthorize("hasRole('ADMIN')")
    public ResponseEntity<Map<String, String>> listUsers() {
        return ResponseEntity.ok(Map.of("message", "User list - ADMIN only"));
    }

    /**
     * ✅ CONCEPT: @PostAuthorize - checks AFTER method returns
     * Useful when you need the return value for the check
     */
    @GetMapping("/user/profile/{username}")
    @PreAuthorize("#username == authentication.principal.username or hasRole('ADMIN')")
    public ResponseEntity<Map<String, String>> getProfile(@PathVariable String username) {
        return ResponseEntity.ok(Map.of(
            "message", "Profile for: " + username,
            "note", "Only owner or ADMIN can access this"
        ));
    }
}
