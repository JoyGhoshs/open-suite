package opensuite.nuclei;

import opensuite.testkit.Expect;
import opensuite.testkit.Harness;

import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.FileTime;
import java.util.Comparator;
import java.util.List;

public final class TemplateCatalogTest {
    public void run() {
        Harness.suite("template catalog");
        test("metadata survives repeated cache hits and is scoped to the selected folder", () -> {
            Path scratch = Files.createTempDirectory("template-catalog-");
            try {
                Path first = Files.createDirectory(scratch.resolve("first"));
                Path second = Files.createDirectory(scratch.resolve("second"));
                Path cache = scratch.resolve("catalog.tsv");
                Path template = first.resolve("example.yaml");
                String yaml = """
                        id: sample-one
                        info:
                          # Metadata only
                          name: Example template
                          severity: MEDIUM
                          tags: [example, inventory]
                        """;
                Files.writeString(template, yaml);
                var load = NucleiTemplates.load(first, cache, () -> false);
                Expect.isTrue(load.parsed() == 1 && load.entries().size() == 1 && load.problems().isEmpty(), "one template indexed");
                for (int i = 0; i < 2; i++) {
                    var cached = NucleiTemplates.load(first, cache, () -> false);
                    Expect.isTrue(cached.parsed() == 0 && cached.entries().equals(load.entries()), "metadata survives cache rewrites");
                }
                var matching = NucleiTemplates.select(load.entries(), List.of("medium"), List.of(), "inventory");
                Expect.isTrue(matching.equals(load.entries()), "metadata remains searchable");
                Path other = Files.writeString(second.resolve("example.yaml"), yaml.replace("sample-one", "sample-two"));
                FileTime timestamp = Files.getLastModifiedTime(template);
                Files.setLastModifiedTime(other, timestamp);
                var switched = NucleiTemplates.load(second, cache, () -> false);
                Expect.isTrue(switched.parsed() == 1 && switched.entries().getFirst().id().equals("sample-two"), "different root ignores cache");
                Files.writeString(other, yaml.replace("sample-one", "sample-updated"));
                Files.setLastModifiedTime(other, timestamp);
                var changed = NucleiTemplates.load(second, cache, () -> false);
                Expect.isTrue(changed.parsed() == 1 && changed.entries().getFirst().id().equals("sample-updated"), "changed file is reindexed");
            } finally {
                try (var tree = Files.walk(scratch)) {
                    for (Path file : tree.sorted(Comparator.reverseOrder()).toList()) Files.delete(file);
                }
            }
        });

        test("invalid and oversized files do not hide valid metadata", () -> {
            Path root = Files.createTempDirectory("template-invalid-");
            try {
                Files.writeString(root.resolve("invalid.yml"), "unrelated: true\n");
                Files.writeString(root.resolve("oversized.yml"), "x".repeat(1024 * 1024 + 1));
                Files.writeString(root.resolve("valid.yml"), "id: inventory\ninfo:\n  name: Inventory\n");
                var load = NucleiTemplates.load(root, null, () -> false);
                Expect.isTrue(load.entries().size() == 1 && load.entries().getFirst().id().equals("inventory"), "valid row retained");
                Expect.isTrue(load.problems().size() == 2 && load.problems().stream().anyMatch(p -> p.contains("1 MiB")), "invalid rows reported");
            } finally {
                try (var tree = Files.walk(root)) {
                    for (Path file : tree.sorted(Comparator.reverseOrder()).toList()) Files.delete(file);
                }
            }
        });
    }

    private static void test(String name, CheckedAction action) {
        Harness.test(name, () -> {
            try {
                action.run();
            } catch (Exception e) {
                throw new AssertionError(e);
            }
        });
    }

    @FunctionalInterface
    private interface CheckedAction { void run() throws Exception; }
}
