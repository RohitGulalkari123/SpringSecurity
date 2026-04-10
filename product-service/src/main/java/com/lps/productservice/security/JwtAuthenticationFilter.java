package com.lps.productservice.security;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.lang.NonNull;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.util.List;

/**
 * ✅ CONCEPT: Stateless JWT Validation in Resource Service
 *
 * Unlike auth-service, product-service has NO UserDetailsService and NO DB.
 * It validates JWT signature + expiry, then extracts claims (username, role)
 * directly from the token payload to build the Authentication object.
 *
 * This demonstrates TRUE stateless microservice JWT: no inter-service call needed.
 */
@Slf4j
@Component
@RequiredArgsConstructor
public class JwtAuthenticationFilter extends OncePerRequestFilter {

    private final JwtService jwtService;

    @Override
    protected void doFilterInternal(@NonNull HttpServletRequest request,
                                    @NonNull HttpServletResponse response,
                                    @NonNull FilterChain filterChain)
            throws ServletException, IOException {

        final String authHeader = request.getHeader("Authorization");

        if (authHeader == null || !authHeader.startsWith("Bearer ")) {
            filterChain.doFilter(request, response);
            return;
        }

        final String jwt = authHeader.substring(7);

        try {
            String username = jwtService.extractUsername(jwt);
            String role     = jwtService.extractRole(jwt);   // e.g. "ROLE_ADMIN"

            if (username != null
                    && SecurityContextHolder.getContext().getAuthentication() == null
                    && jwtService.isTokenValid(jwt, username)) {

                // ✅ Build Authentication directly from JWT claims (no DB call!)
                UsernamePasswordAuthenticationToken authToken =
                    new UsernamePasswordAuthenticationToken(
                        username,
                        null,
                        List.of(new SimpleGrantedAuthority(role))
                    );

                SecurityContextHolder.getContext().setAuthentication(authToken);
                log.debug("Product-svc auth: user={}, role={}", username, role);
            }
        } catch (Exception e) {
            log.warn("JWT validation failed in product-service: {}", e.getMessage());
        }

        filterChain.doFilter(request, response);
    }
}
