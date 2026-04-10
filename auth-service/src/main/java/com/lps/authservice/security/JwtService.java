package com.lps.authservice.security;

import io.jsonwebtoken.*;
import io.jsonwebtoken.io.Decoders;
import io.jsonwebtoken.security.Keys;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.stereotype.Service;

import java.security.Key;
import java.util.Date;
import java.util.HashMap;
import java.util.Map;
import java.util.function.Function;

/**
 * ✅ CONCEPT: JWT Structure = Header.Payload.Signature
 *
 * HEADER  : {"alg":"HS256","typ":"JWT"}
 * PAYLOAD : {"sub":"john","iat":...,"exp":...,"role":"ADMIN"}  ← CLAIMS
 * SIGNATURE: HMACSHA256(base64(header)+"."+base64(payload), secret)
 *
 * ✅ CONCEPT: JWT is STATELESS - server doesn't store session.
 * Token validity is proven by signature verification alone.
 *
 * ✅ CONCEPT: Claims
 * - Registered : sub (subject), iat (issuedAt), exp (expiration)
 * - Custom     : role, userId, etc.
 */
@Service
public class JwtService {

    @Value("${jwt.secret}")
    private String secretKey;

    @Value("${jwt.access-token-expiry}")
    private long accessTokenExpiry;

    @Value("${jwt.refresh-token-expiry:86400000}")
    private long refreshTokenExpiry;

    // ─────────────────────────────────────────────
    // TOKEN GENERATION
    // ─────────────────────────────────────────────

    public String generateAccessToken(UserDetails userDetails) {
        Map<String, Object> extraClaims = new HashMap<>();
        extraClaims.put("role", userDetails.getAuthorities().iterator().next().getAuthority());
        return buildToken(extraClaims, userDetails, accessTokenExpiry);
    }

    public String generateRefreshToken(UserDetails userDetails) {
        // Refresh token has no role claim - only used for re-issuing access tokens
        return buildToken(new HashMap<>(), userDetails, refreshTokenExpiry);
    }

    private String buildToken(Map<String, Object> extraClaims,
                               UserDetails userDetails, long expiration) {
        return Jwts.builder()
                .setClaims(extraClaims)
                .setSubject(userDetails.getUsername())       // ✅ 'sub' claim
                .setIssuedAt(new Date(System.currentTimeMillis()))   // ✅ 'iat' claim
                .setExpiration(new Date(System.currentTimeMillis() + expiration)) // ✅ 'exp' claim
                .signWith(getSigningKey(), SignatureAlgorithm.HS256)  // ✅ HMAC-SHA256
                .compact();
    }

    // ─────────────────────────────────────────────
    // TOKEN VALIDATION
    // ─────────────────────────────────────────────

    public boolean isTokenValid(String token, UserDetails userDetails) {
        final String username = extractUsername(token);
        // Check: username matches AND token is not expired
        return (username.equals(userDetails.getUsername())) && !isTokenExpired(token);
    }

    private boolean isTokenExpired(String token) {
        return extractExpiration(token).before(new Date());
    }

    // ─────────────────────────────────────────────
    // CLAIMS EXTRACTION
    // ─────────────────────────────────────────────

    public String extractUsername(String token) {
        return extractClaim(token, Claims::getSubject);  // extracts 'sub'
    }

    public Date extractExpiration(String token) {
        return extractClaim(token, Claims::getExpiration);
    }

    public String extractRole(String token) {
        return extractClaim(token, claims -> claims.get("role", String.class));
    }

    public <T> T extractClaim(String token, Function<Claims, T> claimsResolver) {
        final Claims claims = extractAllClaims(token);
        return claimsResolver.apply(claims);
    }

    private Claims extractAllClaims(String token) {
        return Jwts.parserBuilder()
                .setSigningKey(getSigningKey())
                .build()
                .parseClaimsJws(token)   // ✅ Signature verification happens here
                .getBody();
    }

    // ✅ CONCEPT: Secret key must be 256-bit for HS256
    private Key getSigningKey() {
        byte[] keyBytes = Decoders.BASE64.decode(secretKey);
        return Keys.hmacShaKeyFor(keyBytes);
    }

    public long getAccessTokenExpiry() { return accessTokenExpiry; }
}
