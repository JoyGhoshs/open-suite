package opensuite.activescan;

import opensuite.core.HttpClient;
import opensuite.core.HttpMessage;
import opensuite.core.Issue;
import opensuite.core.Param;

import java.util.List;
import java.util.concurrent.ThreadLocalRandom;

/**
 * Confirms reflected cross-site scripting the way kxss (tomnomnom/Emoe) does:
 * first prove the point's own value is reflected verbatim at all, then, once
 * that much is true, probe each HTML/JS/attribute metacharacter individually
 * to see exactly which ones survive unescaped. A literal, non-executing
 * marker (a made-up tag name) proves the general case rather than a real
 * script payload: an unescaped "&lt;" and "&gt;" surviving is already proof
 * the value breaks out of its surrounding markup, the exploitable condition,
 * without constructing anything that would itself execute if ever rendered.
 * The per-character breakdown then says which specific context it breaks —
 * an unescaped "'" alone is a different, narrower bug than an unescaped "<".
 */
public final class ReflectedXssCheck implements ActiveCheck {

    private static final List<String> METACHARACTERS = List.of("\"", "'", "<", ">", "`", "(", ")", ";");

    @Override public String id() { return "reflected-xss"; }

    @Override public List<Issue> run(HttpMessage baseRequest, HttpClient.Result baseline, InsertionPoint point, CheckContext ctx) {
        if (point.type() == Param.Type.COOKIE) return List.of(); // not a surface rendered back into HTML
        String marker = "osxss" + Long.toHexString(ThreadLocalRandom.current().nextLong() & 0xffffffffL);
        String needle = marker + "<zqz>";

        HttpMessage probe = point.apply(needle);
        HttpClient.Result r;
        try { r = ctx.send(probe); } catch (Exception e) { return List.of(); }
        if (!r.ok()) return List.of();

        String body = r.response.bodyText();
        if (!body.contains(needle)) return List.of();
        if (baseline != null && baseline.ok() && baseline.response.bodyText().contains(needle)) return List.of();

        List<String> unfiltered = findUnfilteredChars(point, ctx, marker);

        Issue issue = Issue.builder("Reflected cross-site scripting")
                .high().certain()
                .service(ctx.service())
                .path(probe.path())
                .param(point.name())
                .detail("The value of the " + point + " is reflected in the response without HTML encoding: "
                        + "a unique marker containing \"<\" and \">\" (" + needle + ") was injected and came back "
                        + "unescaped, so attacker-controlled input can break out of the surrounding markup."
                        + (unfiltered.isEmpty() ? "" : " Individually, these metacharacters also survive "
                        + "unescaped: " + String.join(" ", unfiltered) + "."))
                .background("Reflected XSS lets an attacker craft a link that runs script in a victim's "
                        + "browser in the application's own origin, since the response renders the attacker's "
                        + "markup as part of the page.")
                .remediation("HTML-encode user input before writing it into a response, or use a templating "
                        + "system that encodes by default rather than one that requires it to be remembered "
                        + "at every call site.")
                .evidence(needle)
                .tags("xss")
                .request(probe)
                .response(r.response)
                .dedupe(Issue.Dedupe.PARAM)
                .build();
        return List.of(issue);
    }

    /** For each candidate metacharacter, probes it alone wrapped in a fresh unique marker and checks it survives verbatim. */
    private List<String> findUnfilteredChars(InsertionPoint point, CheckContext ctx, String marker) {
        List<String> unfiltered = new java.util.ArrayList<>();
        for (String ch : METACHARACTERS) {
            if (ctx.cancelled()) break;
            String charNeedle = marker + "x" + ch + "y";
            HttpMessage probe = point.apply(charNeedle);
            try {
                HttpClient.Result r = ctx.send(probe);
                if (r.ok() && r.response.bodyText().contains(charNeedle)) unfiltered.add(ch);
            } catch (Exception ignore) {
                // A failed probe for one character just means it isn't counted; the rest still run.
            }
        }
        return unfiltered;
    }
}
