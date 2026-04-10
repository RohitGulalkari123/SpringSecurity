package com.lps.productservice.controller;


import com.lps.productservice.dto.ProductResponse;
import com.lps.productservice.service.ProductService;
import lombok.RequiredArgsConstructor;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.*;

import java.util.List;
import java.util.Map;

/**
 * ✅ CONCEPT: Layered Authorization
 * Layer 1: SecurityConfig URL rules    → checked by SecurityFilterChain
 * Layer 2: @PreAuthorize on method     → checked by AOP proxy (EnableMethodSecurity)
 *
 * Both layers combined = Defense in Depth for authorization.
 */
@RestController
@RequestMapping("/api/products")
@RequiredArgsConstructor
public class ProductController {

    private final ProductService productService;

    // ──────────────────────────────────────────
    // USER + ADMIN accessible
    // ──────────────────────────────────────────

    @GetMapping
    public ResponseEntity<List<ProductResponse>> getAllProducts() {
        return ResponseEntity.ok(productService.findAll());
    }

    @GetMapping("/{id}")
    public ResponseEntity<ProductResponse> getProduct(@PathVariable Long id) {
        return ResponseEntity.ok(productService.findById(id));
    }

    /**
     * ✅ CONCEPT: Authentication injected into controller
     * Spring populates this from SecurityContextHolder automatically.
     */
    @GetMapping("/my-access")
    public ResponseEntity<Map<String, Object>> myAccess(Authentication authentication) {
        return ResponseEntity.ok(Map.of(
            "user",   authentication.getName(),
            "roles",  authentication.getAuthorities(),
            "note",   "Token validated by product-service without calling auth-service"
        ));
    }

    // ──────────────────────────────────────────
    // ADMIN only (double-guarded: URL rule + @PreAuthorize)
    // ──────────────────────────────────────────

    @PostMapping
    @PreAuthorize("hasRole('ADMIN')")
    public ResponseEntity<ProductResponse> createProduct(@RequestBody ProductResponse product,
                                                          Authentication auth) {
        product.setCreatedBy(auth.getName());
        return ResponseEntity.status(HttpStatus.CREATED).body(productService.save(product));
    }

    @PutMapping("/{id}")
    @PreAuthorize("hasRole('ADMIN')")
    public ResponseEntity<ProductResponse> updateProduct(@PathVariable Long id,
                                                          @RequestBody ProductResponse product) {
        return ResponseEntity.ok(productService.update(id, product));
    }

    @DeleteMapping("/{id}")
    @PreAuthorize("hasRole('ADMIN')")
    public ResponseEntity<Map<String, String>> deleteProduct(@PathVariable Long id) {
        productService.delete(id);
        return ResponseEntity.ok(Map.of("message", "Product " + id + " deleted"));
    }
}
