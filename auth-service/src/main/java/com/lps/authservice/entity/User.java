package com.lps.authservice.entity;

import jakarta.persistence.*;
import lombok.*;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.userdetails.UserDetails;

import java.util.Collection;
import java.util.List;

/**
 * ✅ CONCEPT: UserDetails Interface
 * Spring Security uses UserDetails to hold authenticated user info.
 * By implementing it directly on the Entity, we avoid a separate wrapper class.
 *
 * Key methods:
 * - getAuthorities()  → roles/permissions (ROLE_USER, ROLE_ADMIN)
 * - isAccountNonExpired/Locked/CredentialsNonExpired/isEnabled → account status checks
 */
@Entity
@Table(name = "users")
@Data
@Builder
@NoArgsConstructor
@AllArgsConstructor
public class User implements UserDetails {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(unique = true, nullable = false)
    private String username;

    @Column(unique = true, nullable = false)
    private String email;

    @Column(nullable = false)
    private String password;  // ✅ CONCEPT: Stored as BCrypt hash, NEVER plain text

    @Enumerated(EnumType.STRING)
    private Role role;

    // Refresh token stored in DB (simple approach - production use Redis/separate table)
    private String refreshToken;

    private boolean enabled = true;

    // ✅ CONCEPT: getAuthorities() maps Role enum → Spring GrantedAuthority
    // ROLE_ prefix is mandatory for hasRole() expressions
    @Override
    public Collection<? extends GrantedAuthority> getAuthorities() {
        return List.of(new SimpleGrantedAuthority("ROLE_" + role.name()));
    }

    @Override public boolean isAccountNonExpired()     { return true; }
    @Override public boolean isAccountNonLocked()      { return true; }
    @Override public boolean isCredentialsNonExpired() { return true; }
    @Override public boolean isEnabled()               { return enabled; }
}
