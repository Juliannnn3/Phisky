
package edu.cun.phishing.controller;

import edu.cun.phishing.analyzer.UrlAnalyzer;
import edu.cun.phishing.model.AnalysisResult;

import org.springframework.web.bind.annotation.*;
import org.springframework.http.HttpStatus;
import org.springframework.web.server.ResponseStatusException;

@RestController
@RequestMapping("/api")
public class UrlController {

    private final UrlAnalyzer analyzer;

    public UrlController(UrlAnalyzer analyzer) {
        this.analyzer = analyzer;
    }

    public record UrlRequest(String url) {
    }

    @PostMapping("/analyze")
    public AnalysisResult analyze(@RequestBody UrlRequest request) {

        try {
            return analyzer.analyze(request.url());

        } catch (IllegalArgumentException e) {
            throw new ResponseStatusException(
                    HttpStatus.BAD_REQUEST,
                    e.getMessage()
            );
        }
    }
}
