package com.lps.authservice.service;

import com.lps.authservice.dto.AuthResponse;
import com.lps.authservice.dto.LoginRequest;
import com.lps.authservice.dto.RefreshTokenRequest;
import com.lps.authservice.dto.RegisterRequest;

import com.lps.authservice.entity.Role;
import com.lps.authservice.entity.User;
import com.lps.authservice.repository.UserRepository;
import com.lps.authservice.security.JwtService;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;

/**
 * ✅ CONCEPT: Authentication Flow
 *
 * REGISTER: saveUser(BCrypt(password)) → generate JWT → return token
 *
 * LOGIN:
 * 1. AuthenticationManager.authenticate(UsernamePasswordAuthenticationToken)
 *    → calls DaoAuthenticationProvider
 *    → calls UserDetailsService.loadUserByUsername()
 *    → calls BCrypt.matches(rawPassword, storedHash)
 *    → throws BadCredentialsException if wrong password
 * 2. Generate JWT
 * 3. Return token
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class AuthService {

    private final UserRepository userRepository;
    private final PasswordEncoder passwordEncoder;
    private final JwtService jwtService;
    private final AuthenticationManager authenticationManager;

    public AuthResponse register(RegisterRequest request) {
        if (userRepository.existsByUsername(request.getUsername())) {
            throw new RuntimeException("Username already exists: " + request.getUsername());
        }
        if (userRepository.existsByEmail(request.getEmail())) {
            throw new RuntimeException("Email already registered: " + request.getEmail());
        }

        // ✅ CONCEPT: Password always stored as BCrypt hash
        User user = User.builder()
                .username(request.getUsername())
                .email(request.getEmail())
                .password(passwordEncoder.encode(request.getPassword()))
                .role(Role.valueOf(request.getRole().toUpperCase()))
                .enabled(true)
                .build();

        String accessToken  = jwtService.generateAccessToken(user);
        String refreshToken = jwtService.generateRefreshToken(user);
        user.setRefreshToken(refreshToken);

        userRepository.save(user);
        log.info("User registered: {}", user.getUsername());

        return buildAuthResponse(user, accessToken, refreshToken);
    }

    public AuthResponse login(LoginRequest request) {
        // ✅ CONCEPT: AuthenticationManager.authenticate()
        // This is the Spring Security authentication trigger.
        // Throws AuthenticationException (BadCredentialsException) on failure.
        authenticationManager.authenticate(
            new UsernamePasswordAuthenticationToken(
                request.getUsername(),
                request.getPassword()
            )
        );

        User user = userRepository.findByUsername(request.getUsername())
                .orElseThrow(() -> new RuntimeException("User not found"));

        String accessToken  = jwtService.generateAccessToken(user);
        String refreshToken = jwtService.generateRefreshToken(user);
        user.setRefreshToken(refreshToken);
        userRepository.save(user);

        log.info("User logged in: {}", user.getUsername());
        return buildAuthResponse(user, accessToken, refreshToken);
    }

    public AuthResponse refreshToken(RefreshTokenRequest request) {
        String refreshToken = request.getRefreshToken();

        // Find user by stored refresh token
        User user = userRepository.findByRefreshToken(refreshToken)
                .orElseThrow(() -> new RuntimeException("Invalid refresh token"));

        // Validate the refresh token
        if (!jwtService.isTokenValid(refreshToken, user)) {
            throw new RuntimeException("Refresh token expired or invalid");
        }

        // Issue NEW access token (refresh token stays the same)
        String newAccessToken = jwtService.generateAccessToken(user);
        return buildAuthResponse(user, newAccessToken, refreshToken);
    }

    public void logout(String username) {
        userRepository.findByUsername(username).ifPresent(user -> {
            user.setRefreshToken(null);  // Invalidate refresh token
            userRepository.save(user);
        });
    }

    private AuthResponse buildAuthResponse(User user, String accessToken, String refreshToken) {
        return AuthResponse.builder()
                .accessToken(accessToken)
                .refreshToken(refreshToken)
                .tokenType("Bearer")
                .username(user.getUsername())
                .role(user.getRole().name())
                .expiresIn(jwtService.getAccessTokenExpiry() / 1000)
                .build();
    }
}
