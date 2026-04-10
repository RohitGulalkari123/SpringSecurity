package com.lps.authservice.config;


import com.lps.authservice.security.CustomAccessDeniedHandler;
import com.lps.authservice.security.CustomAuthEntryPoint;
import com.lps.authservice.security.JwtAuthenticationFilter;
import lombok.RequiredArgsConstructor;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.AuthenticationProvider;
import org.springframework.security.authentication.dao.DaoAuthenticationProvider;
import org.springframework.security.config.annotation.authentication.configuration.AuthenticationConfiguration;
import org.springframework.security.config.annotation.method.configuration.EnableMethodSecurity;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.config.annotation.web.configurers.AbstractHttpConfigurer;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.UsernamePasswordAuthenticationFilter;
import org.springframework.web.cors.CorsConfiguration;
import org.springframework.web.cors.CorsConfigurationSource;
import org.springframework.web.cors.UrlBasedCorsConfigurationSource;

import java.util.List;

/**
 * ✅ CONCEPT: SecurityFilterChain (Spring Security 6+)
 * Replaces the old WebSecurityConfigurerAdapter (deprecated).
 * Defines the entire security pipeline as a Bean.
 *
 * ✅ CONCEPT: @EnableWebSecurity
 * Enables Spring Security's web security support.
 *
 * ✅ CONCEPT: @EnableMethodSecurity
 * Enables @PreAuthorize, @PostAuthorize, @Secured on methods.
 * prePostEnabled=true enables @PreAuthorize/@PostAuthorize
 */
@Configuration
@EnableWebSecurity
@EnableMethodSecurity(prePostEnabled = true)
@RequiredArgsConstructor
public class SecurityConfig {

    private final JwtAuthenticationFilter jwtAuthFilter;
    private final UserDetailsService userDetailsService;
    private final CustomAuthEntryPoint authEntryPoint;
    private final CustomAccessDeniedHandler accessDeniedHandler;

    @Bean
    public SecurityFilterChain securityFilterChain(HttpSecurity http) throws Exception {
        http
            // ✅ CONCEPT: CSRF disabled for stateless REST APIs
            // CSRF protects stateful sessions; JWT is stateless so it's unnecessary
            .csrf(AbstractHttpConfigurer::disable)

            // ✅ CONCEPT: CORS Configuration
            .cors(cors -> cors.configurationSource(corsConfigurationSource()))

            // ✅ CONCEPT: Authorization Rules (URL-based)
            .authorizeHttpRequests(auth -> auth
                // Public endpoints - no token required
                .requestMatchers(
                    "/api/auth/**",      // login, register, refresh
                    "/h2-console/**",    // H2 DB console
                    "/actuator/health"
                ).permitAll()

                // Admin-only endpoints
                .requestMatchers("/api/admin/**").hasRole("ADMIN")

                // All other requests require authentication
                .anyRequest().authenticated()
            )

            // ✅ CONCEPT: Exception Handling
            .exceptionHandling(ex -> ex
                .authenticationEntryPoint(authEntryPoint)   // 401
                .accessDeniedHandler(accessDeniedHandler)   // 403
            )

            // ✅ CONCEPT: Stateless Session Management
            // CRITICAL for JWT: Spring must NOT create/use HTTP sessions
            // Each request must carry its own JWT token
            .sessionManagement(session -> session
                .sessionCreationPolicy(SessionCreationPolicy.STATELESS)
            )

            // ✅ CONCEPT: AuthenticationProvider
            // Plugs in our custom UserDetailsService + PasswordEncoder
            .authenticationProvider(authenticationProvider())

            // ✅ CONCEPT: Filter Ordering
            // Our JWT filter runs BEFORE Spring's UsernamePasswordAuthenticationFilter
            .addFilterBefore(jwtAuthFilter, UsernamePasswordAuthenticationFilter.class)

            // Allow H2 console frames (dev only)
            .headers(headers -> headers.frameOptions(fo -> fo.sameOrigin()));

        return http.build();
    }

    /**
     * ✅ CONCEPT: DaoAuthenticationProvider
     * Connects UserDetailsService + PasswordEncoder.
     * Used by AuthenticationManager during login.
     */
    @Bean
    public AuthenticationProvider authenticationProvider() {
        DaoAuthenticationProvider provider = new DaoAuthenticationProvider(userDetailsService);
        provider.setPasswordEncoder(passwordEncoder());
        return provider;
    }

    /**
     * ✅ CONCEPT: AuthenticationManager
     * Core Spring Security interface that processes Authentication requests.
     * We expose it as a Bean so AuthService can call authenticate().
     */
    @Bean
    public AuthenticationManager authenticationManager(
            AuthenticationConfiguration config) throws Exception {
        return config.getAuthenticationManager();
    }

    /**
     * ✅ CONCEPT: BCryptPasswordEncoder
     * - One-way hashing with random salt
     * - Work factor (default=10) makes brute-force expensive
     * - NEVER use MD5/SHA1 for passwords
     */
    @Bean
    public PasswordEncoder passwordEncoder() {
        return new BCryptPasswordEncoder();
    }

    /**
     * ✅ CONCEPT: CORS (Cross-Origin Resource Sharing)
     * Allows frontend (React/Angular on port 3000) to call this API.
     * Must be configured in Spring Security, not just MVC.
     */
    @Bean
    public CorsConfigurationSource corsConfigurationSource() {
        CorsConfiguration config = new CorsConfiguration();
        config.setAllowedOrigins(List.of("http://localhost:3000", "http://localhost:4200"));
        config.setAllowedMethods(List.of("GET", "POST", "PUT", "DELETE", "OPTIONS"));
        config.setAllowedHeaders(List.of("Authorization", "Content-Type"));
        config.setAllowCredentials(true);

        UrlBasedCorsConfigurationSource source = new UrlBasedCorsConfigurationSource();
        source.registerCorsConfiguration("/**", config);
        return source;
    }
}
