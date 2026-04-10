package com.lps.authservice.security;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.lang.NonNull;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.web.authentication.WebAuthenticationDetailsSource;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;

/**
 * ✅ CONCEPT: OncePerRequestFilter
 * Guarantees this filter runs EXACTLY ONCE per HTTP request.
 *
 * ✅ CONCEPT: JWT Filter Flow (happens BEFORE UsernamePasswordAuthenticationFilter)
 * 1. Extract token from "Authorization: Bearer <token>" header
 * 2. Validate token (signature + expiry)
 * 3. Load UserDetails from DB
 * 4. Set Authentication in SecurityContext
 * 5. Chain continues → controller is reached
 *
 * ✅ CONCEPT: SecurityContextHolder
 * Stores authentication for the current thread.
 * Spring Security checks this before allowing access to protected resources.
 */
@Slf4j
@Component
@RequiredArgsConstructor
public class JwtAuthenticationFilter extends OncePerRequestFilter {

    private final JwtService jwtService;
    private final UserDetailsService userDetailsService;  // ✅ CONCEPT: UserDetailsService

    @Override
    protected void doFilterInternal(@NonNull HttpServletRequest request,
                                    @NonNull HttpServletResponse response,
                                    @NonNull FilterChain filterChain)
            throws ServletException, IOException {

        // Step 1: Extract Authorization header
        final String authHeader = request.getHeader("Authorization");

        // ✅ CONCEPT: Bearer token format
        if (authHeader == null || !authHeader.startsWith("Bearer ")) {
            filterChain.doFilter(request, response);
            return;
        }

        // Step 2: Extract JWT token (skip "Bearer ")
        final String jwt = authHeader.substring(7);
        final String username;

        try {
            username = jwtService.extractUsername(jwt);
        } catch (Exception e) {
            log.warn("JWT parsing failed: {}", e.getMessage());
            filterChain.doFilter(request, response);
            return;
        }

        // Step 3: Check if user is NOT already authenticated
        if (username != null && SecurityContextHolder.getContext().getAuthentication() == null) {

            // Step 4: Load user from DB
            UserDetails userDetails = userDetailsService.loadUserByUsername(username);

            // Step 5: Validate token against UserDetails
            if (jwtService.isTokenValid(jwt, userDetails)) {

                // Step 6: Create Authentication object
                // ✅ CONCEPT: UsernamePasswordAuthenticationToken
                // principal=user, credentials=null (stateless), authorities=roles
                UsernamePasswordAuthenticationToken authToken =
                    new UsernamePasswordAuthenticationToken(
                        userDetails,
                        null,  // No credentials needed (token already validated)
                        userDetails.getAuthorities()
                    );

                authToken.setDetails(
                    new WebAuthenticationDetailsSource().buildDetails(request)
                );

                // Step 7: Set in SecurityContext → marks user as authenticated
                // ✅ CONCEPT: SecurityContextHolder - thread-local auth storage
                SecurityContextHolder.getContext().setAuthentication(authToken);
                log.debug("Authenticated user: {}, roles: {}", username, userDetails.getAuthorities());
            }
        }

        filterChain.doFilter(request, response);
    }
}
