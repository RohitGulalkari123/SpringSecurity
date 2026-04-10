package com.lps.productservice.service;

import com.lps.productservice.dto.ProductResponse;
import org.springframework.stereotype.Service;

import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicLong;

/** In-memory product store — no DB needed for this POC */
@Service
public class ProductService {

    private final Map<Long, ProductResponse> store = new ConcurrentHashMap<>();
    private final AtomicLong idGen = new AtomicLong(1);

    public ProductService() {
        // Seed data
        save(ProductResponse.builder().name("Laptop").category("Electronics").price(75000).createdBy("admin").build());
        save(ProductResponse.builder().name("Desk Chair").category("Furniture").price(12000).createdBy("admin").build());
        save(ProductResponse.builder().name("Java Book").category("Books").price(850).createdBy("admin").build());
    }

    public List<ProductResponse> findAll() {
        return List.copyOf(store.values());
    }

    public ProductResponse findById(Long id) {
        if (!store.containsKey(id)) throw new RuntimeException("Product not found: " + id);
        return store.get(id);
    }

    public ProductResponse save(ProductResponse product) {
        long id = idGen.getAndIncrement();
        product.setId(id);
        store.put(id, product);
        return product;
    }

    public ProductResponse update(Long id, ProductResponse updated) {
        if (!store.containsKey(id)) throw new RuntimeException("Product not found: " + id);
        updated.setId(id);
        store.put(id, updated);
        return updated;
    }

    public void delete(Long id) {
        if (!store.containsKey(id)) throw new RuntimeException("Product not found: " + id);
        store.remove(id);
    }
}
