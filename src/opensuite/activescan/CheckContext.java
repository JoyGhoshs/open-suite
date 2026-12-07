package opensuite.activescan;

import opensuite.core.HttpClient;
import opensuite.core.HttpMessage;
import opensuite.core.HttpService;

/** What an {@link ActiveCheck} needs to probe a target: where to send, and how. */
public final class CheckContext {
    private final HttpService service;
    private final HttpClient client = new HttpClient();
    private final HttpClient.Options options;
    private final java.util.function.BooleanSupplier cancelled;
    private final int styleBudget;

    public CheckContext(HttpService service) {
        this(service, defaultOptions(), () -> false, Integer.MAX_VALUE);
    }

    public CheckContext(HttpService service, HttpClient.Options options) {
        this(service, options, () -> false, Integer.MAX_VALUE);
    }

    public CheckContext(HttpService service, java.util.function.BooleanSupplier cancelled) {
        this(service, defaultOptions(), cancelled, Integer.MAX_VALUE);
    }

    public CheckContext(HttpService service, java.util.function.BooleanSupplier cancelled, int styleBudget) {
        this(service, defaultOptions(), cancelled, styleBudget);
    }

    public CheckContext(HttpService service, HttpClient.Options options, java.util.function.BooleanSupplier cancelled, int styleBudget) {
        this.service = service;
        this.options = options;
        this.cancelled = cancelled;
        this.styleBudget = styleBudget;
    }

    private static HttpClient.Options defaultOptions() {
        HttpClient.Options o = new HttpClient.Options();
        o.connectTimeoutMs = 10_000;
        o.readTimeoutMs = 15_000;
        return o;
    }

    public HttpService service() { return service; }

    /** Whether the scan this check is part of has been cancelled: a check with its own multi-request loop (several payload styles, a per-character probe) should stop between requests rather than only after it returns. */
    public boolean cancelled() { return cancelled.getAsBoolean(); }

    /** How many payload styles a check with several should try before giving up on one insertion point, set by the scan's own tier (see {@link opensuite.engine.ScanConfig#nativeCheckStyleBudget()}). Always at least 1. */
    public int styleBudget() { return styleBudget; }

    public HttpClient.Result send(HttpMessage request) {
        return client.send(service, request, options);
    }
}
