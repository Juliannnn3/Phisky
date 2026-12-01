
package edu.cun.phishing.analyzer;

import edu.cun.phishing.model.AnalysisResult;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

class UrlAnalyzerTest {

    private final UrlAnalyzer analyzer = new UrlAnalyzer();

    @Test
    void detectsLowRisk() {
        AnalysisResult result =
                analyzer.analyze("https://example.com");

        assertEquals(0, result.score());
        assertEquals("BAJO", result.riskLevel());
        assertTrue(result.indicators().isEmpty());
    }

    @Test
    void addsHttpsAutomatically() {
        AnalysisResult result =
                analyzer.analyze("example.com");

        assertEquals("https://example.com", result.url());
    }

    @Test
    void detectsHttp() {
        AnalysisResult result =
                analyzer.analyze("http://example.com");

        assertEquals(15, result.score());
    }

    @Test
    void detectsIpAddress() {
        AnalysisResult result =
                analyzer.analyze("https://192.0.2.10");

        assertEquals(30, result.score());
        assertEquals("MEDIO", result.riskLevel());
    }

    @Test
    void detectsAtSymbol() {
        AnalysisResult result =
                analyzer.analyze("https://example.com@other.example");

        assertEquals(30, result.score());
    }

    @Test
    void detectsSuspiciousWords() {
        AnalysisResult result =
                analyzer.analyze("https://example.com/login/verify");

        assertEquals(20, result.score());
    }

    @Test
    void detectsMultipleSubdomains() {
        AnalysisResult result =
                analyzer.analyze("https://a.b.c.example.com");

        assertEquals(15, result.score());
    }

    @Test
    void detectsLongUrl() {
        AnalysisResult result =
                analyzer.analyze(
                        "https://example.com/" + "a".repeat(101)
                );

        assertEquals(10, result.score());
    }

    @Test
    void detectsHighRisk() {
        AnalysisResult result =
                analyzer.analyze(
                        "http://example.com@192.0.2.10/login"
                );

        assertEquals(85, result.score());
        assertEquals("ALTO", result.riskLevel());
    }

    @Test
    void rejectsInvalidInput() {
        assertThrows(IllegalArgumentException.class,
                () -> analyzer.analyze(""));

        assertThrows(IllegalArgumentException.class,
                () -> analyzer.analyze(null));

        assertThrows(IllegalArgumentException.class,
                () -> analyzer.analyze("https://"));
    }

    // NUEVAS PRUEBAS - PHISKY v0.2.0

    @Test
    void limitsSuspiciousWordScore() {
        AnalysisResult result = analyzer.analyze(
                "https://example.com/login/verify/account/password"
        );

        assertEquals(30, result.score());
    }

    @Test
    void ignoresRepeatedWords() {
        AnalysisResult result = analyzer.analyze(
                "https://example.com/login/login/login"
        );

        assertEquals(10, result.score());
    }

    @Test
    void avoidsPartialWordMatches() {
        AnalysisResult result = analyzer.analyze(
                "https://example.com/accounting"
        );

        assertEquals(0, result.score());
    }

    @Test
    void detectsIncompleteDomain() {
        AnalysisResult result = analyzer.analyze(
                "http://google/update/login/verify/account.com"
        );

        assertEquals(65, result.score());
        assertEquals("ALTO", result.riskLevel());
    }

    // Pruebas de suplantacion de marcas.

    @Test
    void acceptsOfficialBrandDomains() {
        assertEquals(0, analyzer.analyze(
                "https://google.com"
        ).score());

        assertEquals(0, analyzer.analyze(
                "https://accounts.google.com"
        ).score());
    }

    @Test
    void detectsBrandImpersonation() {
        AnalysisResult result = analyzer.analyze(
                "https://google-login.example"
        );

        assertEquals(45, result.score());
        assertEquals("MEDIO", result.riskLevel());
    }

    @Test
    void detectsMisleadingDomainSuffix() {
        assertEquals(35, analyzer.analyze(
                "https://google.com.example"
        ).score());
    }

    @Test
    void ignoresBrandInPath() {
        assertEquals(0, analyzer.analyze(
                "https://example.com/google"
        ).score());
    }

    @Test
    void limitsMultipleBrandPenalty() {
        assertEquals(35, analyzer.analyze(
                "https://google-paypal.example"
        ).score());
    }

    @Test
    void detectsBancolombiaImpersonation() {
        assertEquals(0, analyzer.analyze(
                "https://www.bancolombia.com"
        ).score());

        assertEquals(45, analyzer.analyze(
                "https://bancolombia-verify.example"
        ).score());
    }

}
