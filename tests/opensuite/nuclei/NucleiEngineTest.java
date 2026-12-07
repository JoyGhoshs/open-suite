package opensuite.nuclei;

import opensuite.core.Issue;
import opensuite.spider.Cdp.JsonValue;
import opensuite.testkit.Expect;
import opensuite.testkit.Harness;

/**
 * Exercises {@link NucleiEngine#mapResult} against fixture JSONL lines, the
 * same shape nuclei itself emits with {@code -jsonl -irr}. No bundled binary
 * is needed for this suite: it is a pure parser test.
 */
public final class NucleiEngineTest {
    public void run() {
        Harness.suite("nuclei result mapping");

        Harness.test("a basic http match becomes an issue", () -> {
            String line = "{"
                    + "\"template-id\":\"tech-detect\","
                    + "\"info\":{\"name\":\"Example Tech Detection\",\"severity\":\"info\","
                    + "\"description\":\"Detects an example technology\","
                    + "\"tags\":[\"tech\",\"detect\"],"
                    + "\"reference\":[\"https://example.com/ref\"]},"
                    + "\"host\":\"https://example.org\","
                    + "\"matched-at\":\"https://example.org/\","
                    + "\"request\":\"GET / HTTP/1.1\\r\\nHost: example.org\\r\\n\\r\\n\","
                    + "\"response\":\"HTTP/1.1 200 OK\\r\\n\\r\\nok\""
                    + "}";
            Issue issue = NucleiEngine.mapResult(JsonValue.parse(line));
            Expect.notNull(issue, "an issue is produced");
            Expect.equal(issue.title(), "Example Tech Detection", "title");
            Expect.severity(issue, Issue.Severity.INFORMATION);
            Expect.confidence(issue, Issue.Confidence.FIRM);
            Expect.equal(issue.host(), "example.org", "host");
            Expect.equal(issue.path(), "/", "path");
            Expect.isTrue(issue.tags().contains("tech") && issue.tags().contains("detect"), "tags carried through");
            Expect.isTrue(issue.references().contains("https://example.com/ref"), "reference carried through");
            Expect.evidence(issue, "tech-detect");
            Expect.notNull(issue.request(), "request attached");
            Expect.notNull(issue.response(), "response attached");
        });

        Harness.test("severity bands map as expected", () -> {
            Issue critical = resultWithSeverity("critical");
            Issue high = resultWithSeverity("high");
            Issue medium = resultWithSeverity("medium");
            Issue low = resultWithSeverity("low");
            Issue unknown = resultWithSeverity("unknown");
            Expect.severity(critical, Issue.Severity.HIGH);
            Expect.severity(high, Issue.Severity.HIGH);
            Expect.severity(medium, Issue.Severity.MEDIUM);
            Expect.severity(low, Issue.Severity.LOW);
            Expect.severity(unknown, Issue.Severity.INFORMATION);
        });

        Harness.test("a CWE classification is carried through", () -> {
            String line = "{"
                    + "\"template-id\":\"cve-test\","
                    + "\"info\":{\"name\":\"Test CVE\",\"severity\":\"high\","
                    + "\"classification\":{\"cwe-id\":[\"CWE-89\"]}},"
                    + "\"host\":\"https://example.org\","
                    + "\"matched-at\":\"https://example.org/login\""
                    + "}";
            Issue issue = NucleiEngine.mapResult(JsonValue.parse(line));
            Expect.notNull(issue, "an issue is produced");
            Expect.equal(issue.cwe(), 89, "cwe id parsed");
        });

        Harness.test("a real nuclei JSONL line (captured from a live run) maps correctly", () -> {
            // "host" here is bare, no scheme, as nuclei actually emits it; this
            // result has "matched-at" too, which is the path that is used.
            String line = "{\"template-id\":\"always-match-smoke-test\","
                    + "\"info\":{\"name\":\"Smoke Test Always Match\",\"tags\":[\"smoke\"],"
                    + "\"description\":\"Matches any 200 response\",\"severity\":\"high\","
                    + "\"classification\":{\"cwe-id\":[\"cwe-200\"]}},"
                    + "\"type\":\"http\",\"host\":\"127.0.0.1\",\"port\":\"18080\",\"scheme\":\"http\","
                    + "\"matched-at\":\"http://127.0.0.1:18080/\","
                    + "\"request\":\"GET / HTTP/1.1\\r\\nHost: 127.0.0.1:18080\\r\\n\\r\\n\","
                    + "\"response\":\"HTTP/1.0 200 OK\\r\\n\\r\\nok\","
                    + "\"ip\":\"127.0.0.1\",\"matcher-status\":true}";
            Issue issue = NucleiEngine.mapResult(JsonValue.parse(line));
            Expect.notNull(issue, "an issue is produced");
            Expect.equal(issue.title(), "Smoke Test Always Match", "title");
            Expect.severity(issue, Issue.Severity.HIGH);
            Expect.equal(issue.host(), "127.0.0.1", "host");
            Expect.equal(issue.cwe(), 200, "lower-case cwe-id parsed");
        });

        Harness.test("a result with no matched-at is rebuilt from scheme/host/port", () -> {
            String line = "{\"template-id\":\"dns-only\",\"info\":{\"name\":\"DNS Only\",\"severity\":\"low\"},"
                    + "\"type\":\"dns\",\"host\":\"example.org\",\"port\":\"8443\",\"scheme\":\"https\"}";
            Issue issue = NucleiEngine.mapResult(JsonValue.parse(line));
            Expect.notNull(issue, "an issue is produced from host/scheme/port alone");
            Expect.equal(issue.host(), "example.org", "host");
        });

        Harness.test("a result with no usable host is not mapped", () -> {
            String line = "{\"template-id\":\"broken\",\"info\":{\"name\":\"Broken\"}}";
            Expect.isNull(NucleiEngine.mapResult(JsonValue.parse(line)), "no host or matched-at: nothing to map");
        });

        Harness.test("a non-object line is not mapped", () -> {
            Expect.isNull(NucleiEngine.mapResult(JsonValue.parse("[]")), "an array is not a result");
            Expect.isNull(NucleiEngine.mapResult(null), "null is not a result");
        });
    }

    private static Issue resultWithSeverity(String severity) {
        String line = "{\"template-id\":\"t\",\"info\":{\"name\":\"T\",\"severity\":\"" + severity + "\"},"
                + "\"host\":\"https://example.org\",\"matched-at\":\"https://example.org/\"}";
        return NucleiEngine.mapResult(JsonValue.parse(line));
    }
}
