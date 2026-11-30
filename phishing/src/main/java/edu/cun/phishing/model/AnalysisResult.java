package edu.cun.phishing.model;

import java.util.List;

public record AnalysisResult(
        String url,
        int score,
        String riskLevel,
        List<String> indicators
) {
}
