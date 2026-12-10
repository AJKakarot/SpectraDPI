package com.packetanalyzer.web;

import org.springframework.core.io.FileSystemResource;
import org.springframework.core.io.Resource;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.multipart.MultipartFile;

import java.io.IOException;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import java.util.Optional;

/**
 * REST endpoints exposing the DPI Engine, blocking rules, and filtered PCAP downloads.
 */
@RestController
@RequestMapping("/api")
public class DpiController {

    private final DpiWebService service;

    public DpiController(DpiWebService service) {
        this.service = service;
    }

    @GetMapping("/health")
    public Map<String, Object> health() {
        DpiModels.SampleInfo sample = service.getSampleInfo();
        return Map.of(
                "status", "ok",
                "sampleAvailable", sample.available(),
                "sampleName", sample.path(),
                "sampleBytes", sample.sizeBytes()
        );
    }

    @GetMapping("/apps")
    public List<String> apps() {
        return service.getSupportedApps();
    }

    @GetMapping("/rules")
    public DpiModels.RulesState getRules() {
        return service.getRules();
    }

    @PostMapping("/rules")
    public DpiModels.RulesState addRule(@RequestBody DpiModels.RuleRequest request) {
        return service.addRule(request);
    }

    @DeleteMapping("/rules")
    public DpiModels.RulesState removeRule(@RequestParam String type, @RequestParam String value) {
        return service.removeRule(type, value);
    }

    @DeleteMapping("/rules/all")
    public DpiModels.RulesState clearRules() {
        return service.clearRules();
    }

    @PostMapping("/analyze/sample")
    public DpiModels.AnalysisResponse analyzeSample(
            @RequestParam(defaultValue = "2") int lbs,
            @RequestParam(defaultValue = "2") int fps) throws IOException {
        return service.analyzeSample(lbs, fps);
    }

    @PostMapping("/analyze/upload")
    public DpiModels.AnalysisResponse analyzeUpload(
            @RequestParam("file") MultipartFile file,
            @RequestParam(defaultValue = "2") int lbs,
            @RequestParam(defaultValue = "2") int fps) throws IOException {
        return service.analyzeUpload(file, lbs, fps);
    }

    @GetMapping("/jobs/{jobId}/output.pcap")
    public ResponseEntity<Resource> downloadOutput(@PathVariable String jobId) {
        Optional<Path> output = service.getOutputFile(jobId);
        if (output.isEmpty()) {
            return ResponseEntity.notFound().build();
        }
        Resource resource = new FileSystemResource(output.get());
        return ResponseEntity.ok()
                .header(HttpHeaders.CONTENT_DISPOSITION, "attachment; filename=\"filtered-" + jobId + ".pcap\"")
                .contentType(MediaType.APPLICATION_OCTET_STREAM)
                .body(resource);
    }

    @ExceptionHandler(IllegalArgumentException.class)
    public ResponseEntity<Map<String, String>> handleBadRequest(IllegalArgumentException ex) {
        return ResponseEntity.badRequest().body(Map.of("error", ex.getMessage()));
    }

    @ExceptionHandler(IllegalStateException.class)
    public ResponseEntity<Map<String, String>> handleMissingResource(IllegalStateException ex) {
        return ResponseEntity.badRequest().body(Map.of("error", ex.getMessage()));
    }
}
