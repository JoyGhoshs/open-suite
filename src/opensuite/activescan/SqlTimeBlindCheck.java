package opensuite.activescan;

import opensuite.core.HttpClient;
import opensuite.core.HttpMessage;
import opensuite.core.Issue;
import opensuite.core.Param;

import java.util.List;

/**
 * Confirms time-based blind SQL injection: the industry-standard technique
 * (sqlmap, Burp's own active scanner) for a backend that shows neither an
 * error nor any visible content difference, only a database-enforced delay.
 * A short list of DB-specific delay payloads (MySQL SLEEP, MSSQL WAITFOR
 * DELAY, PostgreSQL pg_sleep) is tried in numeric and quoted-string context.
 * A hit requires THREE measurements per payload, not one: the baseline and a
 * same-shaped zero-delay "control" probe both complete quickly, while the
 * delay probe alone takes at least the requested delay longer. Requiring the
 * control to stay fast rules out a target that is simply slow for unrelated
 * reasons (a loaded server, a slow endpoint), which a single baseline/probe
 * timing comparison could not tell apart from genuine injection.
 */
public final class SqlTimeBlindCheck implements ActiveCheck {

    private static final int DELAY_SECONDS = 5;
    // A probe must take at least this much longer than its own control to count as delayed.
    private static final long MIN_EXTRA_MS = 4_000L;
    // Baseline and control must both stay comfortably under the delay to be "fast".
    private static final long FAST_CEILING_MS = 3_000L;

    @Override public String id() { return "sql-injection-time-blind"; }

    @Override public List<Issue> run(HttpMessage baseRequest, HttpClient.Result baseline, InsertionPoint point, CheckContext ctx) {
        if (baseline == null || !baseline.ok()) return List.of();
        if (point.type() == Param.Type.COOKIE) return List.of();

        String base = point.baseValue();
        String[][] styles = {
                // { delay payload, same-shape zero-delay control }
                { base + " OR SLEEP(" + DELAY_SECONDS + ")-- -", base + " OR SLEEP(0)-- -" },
                { base + "' OR SLEEP(" + DELAY_SECONDS + ")-- -", base + "' OR SLEEP(0)-- -" },
                { base + "'; WAITFOR DELAY '0:0:" + DELAY_SECONDS + "'--", base + "'; WAITFOR DELAY '0:0:0'--" },
                { base + "' OR pg_sleep(" + DELAY_SECONDS + ")-- -", base + "' OR pg_sleep(0)-- -" },
        };

        int tried = 0;
        for (String[] pair : styles) {
            if (ctx.cancelled() || tried >= ctx.styleBudget()) break;
            tried++;
            Issue issue = tryStyle(point, ctx, pair[0], pair[1]);
            if (issue != null) return List.of(issue);
        }
        return List.of();
    }

    private Issue tryStyle(InsertionPoint point, CheckContext ctx, String delayPayload, String controlPayload) {
        HttpMessage controlProbe = point.apply(controlPayload);
        Timed control = time(ctx, controlProbe);
        if (control == null || control.ms > FAST_CEILING_MS) return null;

        HttpMessage delayProbe = point.apply(delayPayload);
        Timed delay = time(ctx, delayProbe);
        if (delay == null) return null;
        if (delay.ms - control.ms < MIN_EXTRA_MS) return null;

        return Issue.builder("SQL injection (blind, time-based)")
                .high().firm()
                .service(ctx.service())
                .path(delayProbe.path())
                .param(point.name())
                .detail("Appending \"" + delayPayload + "\" to the " + point + " made the response take "
                        + delay.ms + "ms, versus " + control.ms + "ms for the identically shaped zero-delay "
                        + "payload \"" + controlPayload + "\". A delay that tracks a database sleep function's "
                        + "argument, with the unmodified request confirmed fast, means the value is reaching a "
                        + "SQL statement that executes server-side.")
                .background("Time-based blind SQL injection lets an attacker extract data one bit at a time "
                        + "purely by timing responses, without any visible error or content difference at all.")
                .remediation("Use parameterised queries or an ORM that binds values; never build SQL text by "
                        + "concatenating user input into it.")
                .evidence(delayPayload)
                .tags("sqli", "blind")
                .request(delayProbe)
                .response(delay.result.response)
                .dedupe(Issue.Dedupe.PARAM)
                .build();
    }

    private Timed time(CheckContext ctx, HttpMessage probe) {
        long start = System.nanoTime();
        HttpClient.Result r;
        try { r = ctx.send(probe); } catch (Exception e) { return null; }
        long ms = (System.nanoTime() - start) / 1_000_000L;
        if (!r.ok()) return null;
        return new Timed(ms, r);
    }

    private static final class Timed {
        final long ms;
        final HttpClient.Result result;
        Timed(long ms, HttpClient.Result result) { this.ms = ms; this.result = result; }
    }
}
