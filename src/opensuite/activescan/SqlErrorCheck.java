package opensuite.activescan;

import opensuite.core.HttpClient;
import opensuite.core.HttpMessage;
import opensuite.core.Issue;

import java.util.List;
import java.util.Locale;

/**
 * Confirms error-based SQL injection with a three-way differential: baseline,
 * a single-quote probe, and a same-shape "control" probe that perturbs the
 * value with an ordinary character instead of a SQL meta-character. Requiring
 * the error signature to appear for the quote probe only — never in the
 * baseline, and never in the control — rules out the common false-positive
 * case of a page that errors on *any* unexpected input (length limits, type
 * coercion, non-ASCII rejection) rather than specifically on unescaped SQL
 * syntax, which a single baseline/quote comparison alone cannot tell apart.
 */
public final class SqlErrorCheck implements ActiveCheck {

    private static final List<String> SIGNATURES = List.of(
            "you have an error in your sql syntax", "warning: mysql", "unclosed quotation mark",
            "quoted string not properly terminated", "sqlstate[", "pg_query():", "sqlite3.operationalerror",
            "ora-00933", "ora-01756", "microsoft odbc driver", "unterminated quoted string",
            "system.data.sqlclient.sqlexception", "npgsql.postgresexception",
            "mysql_fetch_array()", "mysql_fetch_assoc()", "mysql_num_rows()", "mysql_query()",
            "valid mysql result", "microsoft ole db provider for sql server", "unexpected end of sql command",
            "pdoexception", "mysqli_sql_exception"
    );

    @Override public String id() { return "sql-injection-error"; }

    @Override public List<Issue> run(HttpMessage baseRequest, HttpClient.Result baseline, InsertionPoint point, CheckContext ctx) {
        if (baseline == null || !baseline.ok()) return List.of();
        String baseBody = lower(baseline.response.bodyText());

        HttpMessage probe = point.apply(point.baseValue() + "'");
        HttpClient.Result r;
        try { r = ctx.send(probe); } catch (Exception e) { return List.of(); }
        if (!r.ok()) return List.of();

        String body = lower(r.response.bodyText());
        String hit = null;
        for (String sig : SIGNATURES) {
            if (body.contains(sig) && !baseBody.contains(sig)) { hit = sig; break; }
        }
        if (hit == null) return List.of();

        HttpMessage control = point.apply(point.baseValue() + "z");
        try {
            HttpClient.Result cr = ctx.send(control);
            if (cr.ok() && lower(cr.response.bodyText()).contains(hit)) return List.of();
        } catch (Exception ignore) {
            // If the control request itself fails to complete, it cannot rule the hit out.
        }

        Issue issue = Issue.builder("SQL injection")
                .high().firm()
                .service(ctx.service())
                .path(probe.path())
                .param(point.name())
                .detail("Appending a single quote to the " + point + " produced a database error (\"" + hit
                        + "\") that the unmodified request does not, suggesting the value reaches a SQL "
                        + "statement without being escaped or parameterised.")
                .background("A value that reaches SQL unescaped can usually be extended into a different "
                        + "query entirely, exposing or modifying data the application never intended to show.")
                .remediation("Use parameterised queries or an ORM that binds values; never build SQL text by "
                        + "concatenating user input into it.")
                .evidence(hit)
                .tags("sqli")
                .request(probe)
                .response(r.response)
                .dedupe(Issue.Dedupe.PARAM)
                .build();
        return List.of(issue);
    }

    private static String lower(String s) { return s == null ? "" : s.toLowerCase(Locale.ROOT); }
}
