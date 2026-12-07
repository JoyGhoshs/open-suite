package opensuite.activescan;

import opensuite.core.HttpClient;
import opensuite.core.HttpMessage;
import opensuite.core.HttpService;
import opensuite.core.Issue;

import java.util.ArrayList;
import java.util.List;

/**
 * Open Suite's own, in-process active-scan engine: no external process, no
 * subprocess, no network hop to a daemon. It enumerates every
 * {@link InsertionPoint} in one captured request and runs every registered
 * {@link ActiveCheck} at each, the same way a Burp-style scanner's
 * insertion-point model works, but owned end to end rather than delegated to
 * ZAP or nuclei. It complements those engines; it does not replace them.
 */
public final class NativeActiveScanEngine {

    private final List<ActiveCheck> checks;

    public NativeActiveScanEngine() { this(CheckRegistry.defaultChecks()); }

    public NativeActiveScanEngine(List<ActiveCheck> checks) { this.checks = List.copyOf(checks); }

    /**
     * Scan one captured request: fetch its own unmodified response once as a
     * baseline, then probe every insertion point with every check, sharing
     * that baseline. One check throwing does not stop the others.
     */
    public List<Issue> scan(HttpService service, HttpMessage request) {
        return scan(service, request, () -> false, Integer.MAX_VALUE);
    }

    /**
     * As {@link #scan(HttpService, HttpMessage)}, but stops promptly between
     * insertion points, and between a check's own internal probes, once
     * {@code cancelled} turns true, rather than running every remaining
     * payload (a multi-style blind-SQLi check can otherwise still be mid-way
     * through several requests, one of them a multi-second timing probe,
     * well after the user has asked a scan to stop). {@code styleBudget} caps
     * how many payload styles a check with several tries per insertion point,
     * from the scan's own tier (see {@link opensuite.engine.ScanConfig#nativeCheckStyleBudget()}).
     */
    public List<Issue> scan(HttpService service, HttpMessage request, java.util.function.BooleanSupplier cancelled, int styleBudget) {
        List<Issue> found = new ArrayList<>();
        CheckContext ctx = new CheckContext(service, cancelled, styleBudget);
        HttpClient.Result baseline;
        try { baseline = ctx.send(request.copy()); } catch (Exception e) { baseline = null; }

        for (InsertionPoint point : InsertionPointFinder.find(request)) {
            if (cancelled.getAsBoolean()) break;
            for (ActiveCheck check : checks) {
                if (cancelled.getAsBoolean()) break;
                try {
                    for (Issue issue : check.run(request, baseline, point, ctx)) {
                        issue.setEngine("native");
                        found.add(issue);
                    }
                } catch (Exception ignore) {
                    // One check's failure must not stop the rest of the scan.
                }
            }
        }
        return found;
    }
}
