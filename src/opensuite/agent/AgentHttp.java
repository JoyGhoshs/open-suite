package opensuite.agent;

import opensuite.spider.Cdp;
import opensuite.spider.Cdp.JsonValue;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.Map;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;

final class AgentHttp {
    static final String INSTRUCTION = "Summarize the provided issue counts for a defensive triage queue. "
            + "Suggest a review order and note what cannot be inferred from counts alone. "
            + "Do not invent findings, affected systems, or evidence.";
    static final int MAX_CALLS = 16;
    private static final int MAX_ATTEMPTS = 3;

    static String string(JsonValue value) {
        return value != null && value.isString() ? value.asString() : "";
    }

    private static final int MAX_RESPONSE_BYTES = 256 * 1024;
    private static final int MAX_ERROR_BYTES = 8 * 1024;
    private static final HttpClient CLIENT = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(20)).build();

    private AgentHttp() { }

    static String quote(String value) {
        return "\"" + Cdp.jsonEscape(value) + "\"";
    }

    static JsonValue parse(String json) throws IOException {
        JsonValue root;
        try {
            root = JsonValue.parseStrict(json);
        } catch (RuntimeException e) {
            throw new IOException("The model endpoint did not return valid JSON.");
        }
        if (!root.isObject() || root.get("error") != null) throw new IOException("The model endpoint returned an invalid response.");
        return root;
    }

    static String requireText(String text) throws IOException {
        if (text.isBlank()) throw new IOException("The model did not return a text summary.");
        return text;
    }

    static void validateBase(String baseUrl) throws IOException {
        try {
            URI base = URI.create(baseUrl);
            String host = base.getHost();
            boolean loopback = "localhost".equalsIgnoreCase(host) || "127.0.0.1".equals(host) || "[::1]".equals(host);
            if (host == null || base.getPort() > 65535 || base.getRawUserInfo() != null
                    || base.getRawQuery() != null || base.getRawFragment() != null
                    || !("https".equalsIgnoreCase(base.getScheme()) || loopback && "http".equalsIgnoreCase(base.getScheme()))) {
                throw new IllegalArgumentException();
            }
        } catch (IllegalArgumentException e) {
            throw new IOException("Use an HTTPS endpoint, or HTTP on localhost, without credentials, a query, or a fragment.");
        }
    }

    static String post(AgentConfig config, String path, String body, Map<String, String> headers) throws IOException {
        for (int attempt = 1; ; attempt++) {
            try {
                return postOnce(config, path, body, headers);
            } catch (RetryableException e) {
                if (attempt >= MAX_ATTEMPTS) throw new IOException(e.getMessage());
                try {
                    Thread.sleep(Math.min(8000L, 1000L << (attempt - 1)) + e.waitMillis());
                } catch (InterruptedException interrupted) {
                    Thread.currentThread().interrupt();
                    throw new IOException("The model request was interrupted.");
                }
            }
        }
    }

    private static final class RetryableException extends IOException {
        private final long waitMillis;
        RetryableException(String message, long waitMillis) {
            super(message);
            this.waitMillis = waitMillis;
        }
        long waitMillis() { return waitMillis; }
    }

    private static String postOnce(AgentConfig config, String path, String body, Map<String, String> headers) throws IOException {
        validateBase(config.baseUrl);
        HttpRequest.Builder request = HttpRequest.newBuilder(URI.create(endpoint(config.baseUrl, path)))
                .timeout(Duration.ofSeconds(120))
                .header("Content-Type", "application/json")
                .header("Accept", "application/json")
                .POST(HttpRequest.BodyPublishers.ofString(body, StandardCharsets.UTF_8));
        try {
            for (Map.Entry<String, String> header : headers.entrySet()) {
                if (!header.getValue().isBlank()) request.header(header.getKey(), header.getValue());
            }
        } catch (IllegalArgumentException e) {
            throw new IOException("The model API key contains invalid characters.");
        }
        var pending = CLIENT.sendAsync(request.build(), info -> info.statusCode() / 100 == 2
                ? HttpResponse.BodySubscribers.limiting(HttpResponse.BodySubscribers.ofString(StandardCharsets.UTF_8), MAX_RESPONSE_BYTES)
                : HttpResponse.BodySubscribers.mapping(HttpResponse.BodySubscribers.ofInputStream(), in -> {
                    try (in) {
                        return new String(in.readNBytes(MAX_ERROR_BYTES), StandardCharsets.UTF_8);
                    } catch (IOException e) {
                        return "";
                    }
                }));
        try {
            HttpResponse<String> response = pending.get(120, TimeUnit.SECONDS);
            int code = response.statusCode();
            if (code / 100 != 2) {
                String message = explain(code, response.body());
                if (code == 429 || code == 502 || code == 503 || code == 504 || code == 529) {
                    long wait = response.headers().firstValueAsLong("retry-after").orElse(0L);
                    throw new RetryableException(message, Math.min(30L, Math.max(0L, wait)) * 1000L);
                }
                throw new IOException(message);
            }
            return response.body();
        } catch (InterruptedException e) {
            pending.cancel(true);
            Thread.currentThread().interrupt();
            throw new IOException("The model request was interrupted.");
        } catch (TimeoutException e) {
            pending.cancel(true);
            throw new IOException("The model request timed out.");
        } catch (ExecutionException e) {
            throw new IOException("Could not read the model response (256 KiB limit).");
        }
    }

    /** A message the panel can show as-is: what went wrong and what to check. */
    static String explain(int status) {
        return explain(status, "");
    }

    /**
     * The provider's own error text, when it sent one, so a 400 says what the
     * endpoint objected to instead of only its status code.
     */
    static String explain(int status, String body) {
        String hint = switch (status) {
            case 400 -> "";
            case 401, 403 -> " — the API key was refused";
            case 404 -> " — the model or path does not exist at that base URL";
            case 413 -> " — the request is too large for this endpoint";
            case 429 -> " — rate limited; wait and retry";
            case 500, 502, 503, 504 -> " — the endpoint is failing; retry later";
            default -> "";
        };
        String detail = detail(body);
        String message = "Model endpoint returned HTTP " + status + hint;
        if (detail.isEmpty()) return message + ".";
        if (status == 400 && detail.toLowerCase(java.util.Locale.ROOT).matches(".*\\b(tools?|function[ _]call\\w*)\\b.*")) {
            return message + " — " + detail
                    + ". The model may not support function calling; try one that does, or use Send counts.";
        }
        return message + " — " + detail;
    }

    /** One line from a provider error body, bounded, without JSON syntax. */
    private static String detail(String body) {
        if (body == null || body.isBlank()) return "";
        String text = body;
        try {
            JsonValue root = JsonValue.parseStrict(body);
            JsonValue error = root.get("error");
            text = firstText(error != null && error.isObject() ? error : root, "message", "detail", "error");
        } catch (RuntimeException e) {
            // Not JSON: a proxy or a model server wrote plain text.
        }
        if (text.stripLeading().startsWith("<")) return "";
        text = text.replaceAll("\\s+", " ").strip()
                .replaceAll("(?i)\\b(bearer\\s+)?(sk|key|pk|api|tok)[-_A-Za-z0-9]{16,}", "[redacted]")
                .replaceAll("[A-Za-z0-9+/_-]{32,}", "[redacted]");
        if (text.length() > 300) {
            int end = 300;
            if (Character.isHighSurrogate(text.charAt(end - 1))) end--;
            text = text.substring(0, end).stripTrailing() + "…";
        }
        return text;
    }

    private static String firstText(JsonValue value, String... keys) {
        for (String key : keys) {
            JsonValue found = value.get(key);
            if (found == null) continue;
            if (found.isString() && !found.asString().isBlank()) return found.asString();
            if (found.isObject()) {
                JsonValue nested = found.get("message");
                if (nested != null && nested.isString() && !nested.asString().isBlank()) return nested.asString();
            }
        }
        return "";
    }

    /**
     * Resolve a full path such as {@code /v1/chat/completions} against a base URL
     * that may already end in {@code /v1}, as every OpenAI-compatible endpoint's
     * documented base does.
     */
    static String endpoint(String base, String path) {
        String trimmed = base.trim();
        while (trimmed.endsWith("/")) trimmed = trimmed.substring(0, trimmed.length() - 1);
        if (trimmed.endsWith(path)) return trimmed;
        if (trimmed.endsWith("/v1") && path.startsWith("/v1/")) return trimmed + path.substring(3);
        return trimmed + path;
    }
}
