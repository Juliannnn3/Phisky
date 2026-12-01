
package edu.cun.phishing.analyzer;

import edu.cun.phishing.model.AnalysisResult;
import org.springframework.stereotype.Service;

import java.net.URI;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

@Service
public class UrlAnalyzer {

    public AnalysisResult analyze(String input) {

        if (input == null || input.isBlank()) {
            throw new IllegalArgumentException(
                    "Debes introducir una URL."
            );
        }

        String url = input.trim();

        if (!url.matches("(?i)^https?://.*")) {
            url = "https://" + url;
        }

        URI uri;

        try {
            uri = URI.create(url);
        } catch (IllegalArgumentException e) {
            throw new IllegalArgumentException("URL inválida.");
        }

        String host = uri.getHost();

        if (host == null || host.isBlank()) {
            throw new IllegalArgumentException(
                    "Dominio no válido."
            );
        }

        host = host.toLowerCase(Locale.ROOT);

        int score = 0;
        List<String> indicators = new ArrayList<>();

        // 1. Comprobar HTTP.
        if ("http".equalsIgnoreCase(uri.getScheme())) {
            score += 15;
            indicators.add("Utiliza HTTP sin cifrado.");
        }

        // 2. Detectar direcciones IPv4.
        boolean isIpAddress = host.matches(
                "^(?:\\d{1,3}\\.){3}\\d{1,3}$"
        );

        if (isIpAddress) {
            score += 30;
            indicators.add("Utiliza una dirección IP.");
        }

        // 3. Detectar el carácter @ en la autoridad.
        if (uri.getRawAuthority() != null
                && uri.getRawAuthority().contains("@")) {

            score += 30;

            indicators.add(
                    "Contiene un carácter @ en la autoridad."
            );
        }

        // 4. Analizar longitud.
        if (url.length() > 100) {
            score += 10;
            indicators.add("La URL es demasiado larga.");
        }

        // 5. Analizar subdominios.
        String[] parts = host.split("\\.");

        if (!isIpAddress && parts.length > 3) {
            score += 15;
            indicators.add("Contiene varios subdominios.");
        }

        // 6. Buscar múltiples palabras sospechosas.
        String[] suspiciousWords = {
                "login", "verify", "account",
                "secure", "update", "password"
        };

        List<String> tokens = List.of(
                url.toLowerCase(Locale.ROOT)
                        .split("[^a-z0-9]+")
        );

        List<String> detectedWords = new ArrayList<>();

        for (String word : suspiciousWords) {

            if (tokens.contains(word)) {
                detectedWords.add(word);
            }
        }

        if (!detectedWords.isEmpty()) {

            int wordScore = Math.min(
                    detectedWords.size() * 10, 30
            );

            score += wordScore;

            indicators.add(
                    "Palabras sensibles detectadas: "
                    + String.join(", ", detectedWords)
                    + " (+" + wordScore + " puntos)"
            );
        }

        // 7. Detectar hosts sin dominio completo.
        if (!isIpAddress
                && !host.contains(":")
                && parts.length == 1) {

            score += 20;

            indicators.add(
                    "El host no contiene un dominio completo."
            );
        }

        // Limitar puntuación a 100.
        // 8. Detectar posible suplantacion de marcas.
        java.util.Map<String, List<String>> trustedDomains =
                java.util.Map.of(
                        "google", List.of("google.com", "google.com.co"),
                        "microsoft", List.of("microsoft.com"),
                        "paypal", List.of("paypal.com"),
                        "netflix", List.of("netflix.com"),
                        "bancolombia", List.of(
                                "bancolombia.com",
                                "grupobancolombia.com",
                                "bancol.co"
                        )
                );

        String normalizedHost = host.endsWith(".")
                ? host.substring(0, host.length() - 1)
                : host;

        List<String> hostTokens = List.of(
                normalizedHost.split("[^a-z0-9]+")
        );

        List<String> suspiciousBrands = new ArrayList<>();

        if (!isIpAddress
                && parts.length >= 2
                && !host.contains(":")) {

            for (String brand : trustedDomains.keySet()) {

                if (hostTokens.contains(brand)) {

                    boolean officialDomain = false;

                    for (String domain : trustedDomains.get(brand)) {

                        if (normalizedHost.equals(domain)
                                || normalizedHost.endsWith("." + domain)) {

                            officialDomain = true;
                            break;
                        }
                    }

                    if (!officialDomain) {
                        suspiciousBrands.add(brand);
                    }
                }
            }
        }

        if (!suspiciousBrands.isEmpty()) {

            suspiciousBrands.sort(String::compareTo);

            score += 35;

            indicators.add(
                    "Posible suplantacion de marcas: "
                    + String.join(", ", suspiciousBrands)
            );
        }

        score = Math.min(score, 100);

        // Clasificar nivel de riesgo.
        String riskLevel;

        if (score >= 60) {
            riskLevel = "ALTO";
        } else if (score >= 30) {
            riskLevel = "MEDIO";
        } else {
            riskLevel = "BAJO";
        }

        return new AnalysisResult(
                url,
                score,
                riskLevel,
                List.copyOf(indicators)
        );
    }
}

/*

https://example.com Bajo 0
http://example.com Bajo 15
https://192.0.2.10 Medio 30
http://192.0.2.10/login Medio 55
http://example.com@192.0.2.10/login Alto 85
    Suplantanción De Marcas
https://accounts.google.com
https://google.com.example
https://netflix-login.example
https://bancolombia-verify.example

*/