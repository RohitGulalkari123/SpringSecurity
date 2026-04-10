package com.lps.authservice.security;

import com.lps.authservice.repository.UserRepository;
import lombok.RequiredArgsConstructor;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.stereotype.Service;

/**
 * ✅ CONCEPT: UserDetailsService
 * Spring Security calls loadUserByUsername() during authentication.
 * We override this to load user from OUR database (not in-memory).
 *
 * Used by:
 * - DaoAuthenticationProvider (during login)
 * - JwtAuthenticationFilter (during token validation)
 */
@Service
@RequiredArgsConstructor
public class CustomUserDetailsService implements UserDetailsService {

    private final UserRepository userRepository;

    @Override
    public UserDetails loadUserByUsername(String username) throws UsernameNotFoundException {
        return userRepository.findByUsername(username)
                .orElseThrow(() -> new UsernameNotFoundException(
                        "User not found: " + username));
    }
}
