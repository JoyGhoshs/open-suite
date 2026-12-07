package opensuite.core;

import opensuite.spider.Cdp.JsonValue;

import java.util.EnumMap;
import java.util.List;

/** Aggregate-only snapshot for local defensive triage. */
public record TriageSummary(int high, int medium, int low, int information) {
    public static TriageSummary fromIssues(List<Issue> issues) {
        var counts = new EnumMap<Issue.Severity, Integer>(Issue.Severity.class);
        for (Issue issue : issues) counts.merge(issue.severity(), 1, Integer::sum);
        return new TriageSummary(counts.getOrDefault(Issue.Severity.HIGH, 0),
                counts.getOrDefault(Issue.Severity.MEDIUM, 0), counts.getOrDefault(Issue.Severity.LOW, 0),
                counts.getOrDefault(Issue.Severity.INFORMATION, 0));
    }

    public String json() {
        return "{\"high\":" + high + ",\"medium\":" + medium + ",\"low\":" + low
                + ",\"information\":" + information + "}";
    }

    public static TriageSummary parse(String text) {
        JsonValue value = JsonValue.parseStrict(text);
        if (value.keys().size() != 4) throw new IllegalArgumentException("Invalid triage summary");
        return new TriageSummary(count(value, "high"), count(value, "medium"),
                count(value, "low"), count(value, "information"));
    }

    private static int count(JsonValue value, String key) {
        JsonValue count = value.get(key);
        if (count == null || !count.isNumber() || !count.raw().matches("0|[1-9][0-9]{0,9}")) {
            throw new IllegalArgumentException("Invalid triage summary count");
        }
        return Integer.parseInt(count.raw());
    }
}
