package com.packetanalyzer.web;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;

/**
 * Spring Boot entrypoint serving the DPI Engine REST API and Web Dashboard.
 */
@SpringBootApplication
public class DpiWebApplication {
    public static void main(String[] args) {
        SpringApplication.run(DpiWebApplication.class, args);
    }
}
