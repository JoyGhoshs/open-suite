package opensuite.activescan;

import opensuite.core.HttpClient;
import opensuite.core.HttpMessage;
import opensuite.core.Issue;
import opensuite.core.Param;

import java.util.List;
import java.util.Locale;

/**
 * Confirms an open redirect, gated on the insertion point's own name: a
 * param called {@code id} or {@code q} carrying a URL out to an attacker's
 * site is not a realistic test (and would be pure noise run against every
 * parameter everywhere), but one called {@code redirect}, {@code url},
 * {@code next}, {@code return} or similar is a well-known, common carrier
 * for exactly this bug. The keyword list is the redirect-relevant subset of
 * tomnomnom/1ndianl33t's gf-patterns project (MIT): real-world parameter
 * names known to carry a destination URL, used the same way here as there -
 * to decide where a check is worth running at all, not to decide what the
 * check itself looks for.
 */
public final class OpenRedirectCheck implements ActiveCheck {

    private static final List<String> REDIRECT_PARAM_NAMES = List.of(
            "redirect", "redirecturl", "redirect_uri", "redirecturi", "url", "uri", "next", "return",
            "returnurl", "return_to", "continue", "dest", "destination", "to", "out", "view", "window",
            "callback", "forward", "goto", "target", "navigation", "site", "domain", "path"
    );

    @Override public String id() { return "open-redirect"; }

    @Override public List<Issue> run(HttpMessage baseRequest, HttpClient.Result baseline, InsertionPoint point, CheckContext ctx) {
        if (point.type() == Param.Type.COOKIE || point.type() == Param.Type.HEADER) return List.of();
        if (!REDIRECT_PARAM_NAMES.contains(point.name().toLowerCase(Locale.ROOT))) return List.of();

        String evilHost = "osredirect" + Long.toHexString(System.nanoTime() & 0xffffffffL) + ".example.org";
        String payload = "https://" + evilHost + "/";

        HttpMessage probe = point.apply(payload);
        HttpClient.Result r;
        try { r = ctx.send(probe); } catch (Exception e) { return List.of(); }

        String location = r.response == null ? null : r.response.header("Location");
        boolean redirectStatus = r.response != null && r.response.statusCode() >= 300 && r.response.statusCode() < 400;
        if (!redirectStatus || location == null || !location.toLowerCase(Locale.ROOT).contains(evilHost)) return List.of();

        Issue issue = Issue.builder("Open redirection")
                .medium().certain()
                .service(ctx.service())
                .path(probe.path())
                .param(point.name())
                .detail("Setting the " + point + " to an attacker-controlled URL (" + payload + ") made the "
                        + "application redirect (HTTP " + r.response.statusCode() + ") straight to it: the "
                        + "response's Location header is \"" + location + "\". The parameter's own name is a "
                        + "well-known carrier for a redirect destination, which is why this value alone, not "
                        + "every parameter, was tried here.")
                .background("An open redirect lets an attacker send a victim a link to the trusted application's "
                        + "own domain that silently forwards them to a phishing site, which the victim is far "
                        + "more likely to trust as a result.")
                .remediation("Validate a redirect target against an allow-list of paths or domains the "
                        + "application actually owns, rather than redirecting to whatever value is supplied.")
                .evidence(location)
                .tags("redirect")
                .request(probe)
                .response(r.response)
                .dedupe(Issue.Dedupe.PARAM)
                .build();
        return List.of(issue);
    }
}
