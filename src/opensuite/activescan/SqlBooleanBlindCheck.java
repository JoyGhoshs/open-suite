package opensuite.activescan;

import opensuite.core.HttpClient;
import opensuite.core.HttpMessage;
import opensuite.core.Issue;
import opensuite.core.Param;

import java.util.List;

/**
 * Confirms boolean-based blind SQL injection: unlike {@link SqlErrorCheck},
 * it looks for no visible error at all, only a change in the response that
 * tracks an injected TRUE/FALSE condition. It sends a pair of same-shaped
 * payloads that differ only in whether the injected boolean evaluates true
 * or false, trying both a numeric-context style ("... AND 1=1" / "... AND
 * 1=2") and a string-context style ("' AND '1'='1" / "' AND '1'='2"), since
 * which one applies depends on how the backend quotes the value, which this
 * check cannot see from the outside. A hit requires: baseline and TRUE
 * responses closely match (the always-true condition changes nothing), and
 * the FALSE response diverges from both (the always-false condition
 * suppresses content the TRUE one did not) — the signature of a condition
 * genuinely reaching a SQL WHERE clause, rather than the value merely
 * affecting output on its own. Rated TENTATIVE, one grade below the
 * error-based check's FIRM: it is a response-shape heuristic, not direct
 * proof the way a parser error is.
 */
public final class SqlBooleanBlindCheck implements ActiveCheck {

    private static final double SIMILAR_LENGTH_RATIO = 0.97;

    @Override public String id() { return "sql-injection-boolean-blind"; }

    @Override public List<Issue> run(HttpMessage baseRequest, HttpClient.Result baseline, InsertionPoint point, CheckContext ctx) {
        if (baseline == null || !baseline.ok()) return List.of();
        if (point.type() == Param.Type.COOKIE) return List.of();

        String base = point.baseValue();
        String[][] styles = {
                { base + " AND 1=1", base + " AND 1=2" },
                { base + "' AND '1'='1", base + "' AND '1'='2" },
        };

        int tried = 0;
        for (String[] pair : styles) {
            if (ctx.cancelled() || tried >= ctx.styleBudget()) break;
            tried++;
            Issue issue = tryStyle(baseline, point, ctx, pair[0], pair[1]);
            if (issue != null) return List.of(issue);
        }
        return List.of();
    }

    private Issue tryStyle(HttpClient.Result baseline, InsertionPoint point, CheckContext ctx,
                            String truePayload, String falsePayload) {
        HttpMessage trueProbe = point.apply(truePayload);
        HttpMessage falseProbe = point.apply(falsePayload);
        HttpClient.Result trueR, falseR;
        try {
            trueR = ctx.send(trueProbe);
            falseR = ctx.send(falseProbe);
        } catch (Exception e) {
            return null;
        }
        if (!trueR.ok() || !falseR.ok()) return null;

        String baseBody = baseline.response.bodyText();
        String trueBody = trueR.response.bodyText();
        String falseBody = falseR.response.bodyText();

        if (!similar(baseBody, trueBody)) return null;
        if (similar(baseBody, falseBody)) return null;
        if (similar(trueBody, falseBody)) return null;

        return Issue.builder("SQL injection (blind, boolean-based)")
                .high().tentative()
                .service(ctx.service())
                .path(trueProbe.path())
                .param(point.name())
                .detail("Appending \"" + truePayload + "\" (always true) to the " + point + " produced a "
                        + "response matching the unmodified baseline, while appending \"" + falsePayload
                        + "\" (always false) produced a meaningfully different response. That pattern is the "
                        + "signature of a condition that reaches a SQL WHERE clause even though no error is "
                        + "ever shown.")
                .background("Blind SQL injection lets an attacker extract data one true/false question at a "
                        + "time, without ever seeing a database error, by watching how the response changes.")
                .remediation("Use parameterised queries or an ORM that binds values; never build SQL text by "
                        + "concatenating user input into it.")
                .evidence(falsePayload)
                .tags("sqli", "blind")
                .request(trueProbe)
                .response(trueR.response)
                .dedupe(Issue.Dedupe.PARAM)
                .build();
    }

    /** A coarse response-shape comparison: near-equal length is treated as "the same page". */
    private static boolean similar(String a, String b) {
        if (a == null) a = "";
        if (b == null) b = "";
        if (a.equals(b)) return true;
        int longer = Math.max(a.length(), b.length());
        if (longer == 0) return true;
        int shorter = Math.min(a.length(), b.length());
        return (double) shorter / longer >= SIMILAR_LENGTH_RATIO;
    }
}
