package opensuite.nuclei;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.LinkOption;
import java.nio.file.StandardCopyOption;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.function.BooleanSupplier;
import java.util.stream.Stream;

/**
 * Lists and parses Nuclei templates from a checkout of the community repository.
 *
 * <p>The official repository holds more than ten thousand files, so the listing
 * is cached in a TSV index keyed by path, mtime and size: a rescan after a sync
 * only parses the files that changed, and opening the panel never stalls the UI
 * on a full parse.
 */
public final class NucleiTemplates {

    public record Entry(Path file, String id, String name, String severity, List<String> tags) {}

    public record Load(List<Entry> entries, List<String> problems, int parsed) {}

    private static final List<String> SKIP = List.of(".git", ".github", "workflows", "helpers");
    private static final int MAX_TEMPLATE_BYTES = 1024 * 1024;

    private NucleiTemplates() { }

    public static List<Path> files(Path root, BooleanSupplier cancelled) throws IOException {
        if (root == null || !Files.isDirectory(root, LinkOption.NOFOLLOW_LINKS)) return List.of();
        List<Path> out = new ArrayList<>();
        try (Stream<Path> walk = Files.find(root, Integer.MAX_VALUE, (f, attrs) -> attrs.isRegularFile())) {
            var paths = walk.iterator();
            while (!cancelled.getAsBoolean() && paths.hasNext()) {
                Path file = paths.next();
                String name = file.getFileName().toString().toLowerCase(Locale.ROOT);
                if (!name.endsWith(".yaml") && !name.endsWith(".yml")) continue;
                boolean skip = false;
                for (Path part : root.relativize(file)) {
                    if (SKIP.contains(part.toString().toLowerCase(Locale.ROOT))) { skip = true; break; }
                }
                if (!skip) out.add(file);
            }
        } catch (UncheckedIOException e) {
            throw e.getCause();
        }
        out.sort(Comparator.comparing(Path::toString));
        return out;
    }

    /**
     * Read the index for {@code root}, parsing only files whose mtime or size
     * changed since the cache was written. Parse failures are reported, not
     * thrown: one broken community template must not hide the other templates.
     */
    public static Load load(Path root, Path cache, BooleanSupplier cancelled) throws IOException {
        root = root.toAbsolutePath().normalize();
        if (!Files.isDirectory(root, LinkOption.NOFOLLOW_LINKS)) throw new IOException("Not a local template directory.");
        List<Path> files = files(root, cancelled);
        List<String> problems = new ArrayList<>();
        List<Entry> entries = new ArrayList<>();
        String header = "catalog-v2\t" + root.toUri().toASCIIString();
        Map<String, String[]> previous = readCache(cache, header);
        List<String> lines = new ArrayList<>();
        lines.add(header);
        int parsed = 0;

        for (Path file : files) {
            if (cancelled.getAsBoolean()) break;
            String rel = root.relativize(file).toString();
            String key = file.toUri().toASCIIString();
            long mtime;
            long size;
            try {
                mtime = Files.getLastModifiedTime(file).toMillis();
                size = Files.size(file);
            } catch (IOException e) {
                problems.add(rel + ": " + e.getMessage());
                continue;
            }
            String[] cached = previous.get(key);
            if (cached != null && cached[0].equals(String.valueOf(mtime)) && cached[1].equals(String.valueOf(size))) {
                entries.add(new Entry(file, cached[2], cached[3], cached[4], split(cached[5])));
                lines.add(key + "\t" + String.join("\t", cached));
                continue;
            }
            try {
                Entry entry = metadata(file);
                entries.add(entry);
                lines.add(record(key, mtime, size, entry));
                parsed++;
            } catch (RuntimeException | IOException e) {
                problems.add(rel + ": " + firstLine(e));
            }
        }

        // A cancelled walk holds a partial index; rewriting the cache then would
        // drop the entries of the templates it never reached.
        if (cache != null && !cancelled.getAsBoolean()) writeCache(cache, lines, problems);
        return new Load(List.copyOf(entries), List.copyOf(problems), parsed);
    }

    private static Entry metadata(Path file) throws IOException {
        byte[] bytes;
        try (var input = Files.newInputStream(file, LinkOption.NOFOLLOW_LINKS)) {
            bytes = input.readNBytes(MAX_TEMPLATE_BYTES + 1);
        }
        if (bytes.length > MAX_TEMPLATE_BYTES) throw new IOException("template exceeds the 1 MiB limit");
        Object document = Yaml.parse(StandardCharsets.UTF_8.newDecoder().decode(java.nio.ByteBuffer.wrap(bytes)).toString());
        if (!(document instanceof Map<?, ?> root) || !(root.get("info") instanceof Map<?, ?> info)
                || !(root.get("id") instanceof String rawId) || rawId.isBlank()) {
            throw new IOException("missing template ID or info");
        }
        String id = oneLine(rawId);
        String name = info.get("name") instanceof String value && !value.isBlank() ? oneLine(value) : id;
        String severity = info.get("severity") instanceof String value && !value.isBlank()
                ? oneLine(value).strip().toLowerCase(Locale.ROOT) : "unknown";
        Object rawTags = info.get("tags");
        List<?> values = rawTags instanceof List<?> list ? list : rawTags instanceof String value ? List.of(value) : List.of();
        List<String> tags = values.stream().filter(String.class::isInstance).map(String.class::cast)
                .flatMap(value -> Stream.of(oneLine(value).split(","))).map(String::strip).filter(tag -> !tag.isEmpty()).toList();
        return new Entry(file, id, name, severity, tags);
    }

    /** Templates matching all the filters that were given; blank filters match everything. */
    public static List<Entry> select(List<Entry> entries, List<String> severities, List<String> tags, String phrase) {
        String needle = phrase == null ? "" : phrase.trim().toLowerCase(Locale.ROOT);
        return entries.stream().filter(e -> {
            if (!severities.isEmpty() && severities.stream().noneMatch(s -> s.equalsIgnoreCase(e.severity()))) return false;
            if (!tags.isEmpty() && tags.stream().noneMatch(t -> e.tags().stream().anyMatch(x -> x.equalsIgnoreCase(t)))) return false;
            if (needle.isEmpty()) return true;
            return e.id().toLowerCase(Locale.ROOT).contains(needle)
                    || e.name().toLowerCase(Locale.ROOT).contains(needle)
                    || e.tags().stream().anyMatch(t -> t.toLowerCase(Locale.ROOT).contains(needle));
        }).toList();
    }

    private static String record(String key, long mtime, long size, Entry e) {
        return String.join("\t", key, String.valueOf(mtime), String.valueOf(size), e.id(), e.name(),
                e.severity(), String.join(",", e.tags()));
    }

    private static Map<String, String[]> readCache(Path cache, String header) {
        Map<String, String[]> out = new java.util.HashMap<>();
        if (cache == null || !Files.isRegularFile(cache, LinkOption.NOFOLLOW_LINKS)) return out;
        try (var reader = Files.newBufferedReader(cache, StandardCharsets.UTF_8)) {
            if (!header.equals(reader.readLine())) return out;
            for (String line; (line = reader.readLine()) != null;) {
                String[] parts = line.split("\t", -1);
                if (parts.length != 7) continue;
                String[] values = new String[6];
                System.arraycopy(parts, 1, values, 0, 6);
                out.put(parts[0], values);
            }
        } catch (IOException | RuntimeException e) {
            // A corrupt cache is only a slower start, never a failure to load.
            out.clear();
        }
        return out;
    }

    private static void writeCache(Path cache, List<String> lines, List<String> problems) {
        try {
            Path parent = cache.toAbsolutePath().getParent();
            Files.createDirectories(parent);
            Path tmp = Files.createTempFile(parent, "catalog-", ".tmp");
            try {
                Files.write(tmp, lines, StandardCharsets.UTF_8);
                Files.move(tmp, cache, StandardCopyOption.REPLACE_EXISTING);
            } finally {
                Files.deleteIfExists(tmp);
            }
        } catch (IOException e) {
            problems.add("template index not saved: " + e.getMessage());
        }
    }

    private static List<String> split(String csv) {
        if (csv == null || csv.isBlank()) return List.of();
        return List.of(csv.split(","));
    }

    private static String oneLine(String value) {
        return value == null ? "" : value.replace('\t', ' ').replace('\n', ' ').replace('\r', ' ');
    }

    private static String firstLine(Throwable e) {
        String message = e.getMessage();
        if (message == null || message.isBlank()) message = e.getClass().getSimpleName();
        int nl = message.indexOf('\n');
        return nl < 0 ? message : message.substring(0, nl);
    }
}
