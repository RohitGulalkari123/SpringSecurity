package com.lps.authservice.security;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.http.MediaType;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.web.AuthenticationEntryPoint;
import org.springframework.stereotype.Component;
import tools.jackson.databind.ObjectMapper;

import java.io.IOException;
import java.util.HashMap;
import java.util.Map;

/**
 * ✅ CONCEPT: AuthenticationEntryPoint
 * Triggered when an UNAUTHENTICATED request hits a protected endpoint.
 * Returns 401 Unauthorized with JSON body (instead of Spring's default HTML error page).
 *
 * Interview Q: "What's the difference between 401 and 403?"
 * - 401 Unauthorized : Not authenticated (no/invalid token) → AuthenticationEntryPoint
 * - 403 Forbidden    : Authenticated but lacks permission   → AccessDeniedHandler
 */
@Component
public class CustomAuthEntryPoint implements AuthenticationEntryPoint {

    @Override
    public void commence(HttpServletRequest request,
                         HttpServletResponse response,
                         AuthenticationException authException) throws IOException {
        response.setContentType(MediaType.APPLICATION_JSON_VALUE);
        response.setStatus(HttpServletResponse.SC_UNAUTHORIZED);  // 401

        Map<String, Object> body = new HashMap<>();
        body.put("status", 401);
        body.put("error", "Unauthorized");
        body.put("message", "Authentication required: " + authException.getMessage());
        body.put("path", request.getServletPath());

        new ObjectMapper().writeValue(response.getOutputStream(), body);
    }
}
