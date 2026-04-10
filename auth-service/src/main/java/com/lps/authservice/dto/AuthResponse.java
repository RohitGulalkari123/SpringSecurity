package com.lps.authservice.dto;
import lombok.*;
/**
 * ✅ CONCEPT: Access Token + Refresh Token pattern
 * - accessToken  : short-lived (15 min), sent in every API call
 * - refreshToken : long-lived (24h), used ONLY to refresh access token
 */
@Data @Builder @NoArgsConstructor @AllArgsConstructor
public class AuthResponse {
    private String accessToken;
    private String refreshToken;
    private String tokenType = "Bearer";
    private String username;
    private String role;
    private long expiresIn;
}
