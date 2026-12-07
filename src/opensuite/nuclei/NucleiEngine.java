package opensuite.nuclei;

import opensuite.core.Debug;
import opensuite.core.HttpMessage;
import opensuite.core.HttpService;
import opensuite.core.Issue;
import opensuite.engine.ZapApi;
import opensuite.spider.Cdp.JsonValue;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.TimeUnit;
import java.util.function.Consumer;
import java.util.zip.ZipEntry;
import java.util.zip.ZipInputStream;

/**
 * Lifecycle for the bundled Nuclei scan engine (ProjectDiscovery, MIT).
 *
 * <p>Nuclei is run with no user interface, as a headless process on the
 * loopback, the same way {@link opensuite.engine.ZapEngine} runs ZAP: Open
 * Suite builds the command line, reads its JSONL output as it is produced,
 * and maps each match into Open Suite's own {@link Issue} model.
 *
 * <p>In a release build the binary and the template corpus are embedded in
 * the application jar as {@code /opensuite/nuclei/nuclei-bin.zip} and
 * {@code /opensuite/nuclei/templates.zip}. On first use they are extracted
 * once to {@code ~/.opensuite/nuclei} and run from there, so a single jar is
 * self-contained. A development build with an {@code engine/nuclei} and
 * {@code engine/nuclei-templates} directory (fetch-nuclei.sh,
 * fetch-nuclei-templates.sh) is used directly, without extraction.
 *
 * <p>Nuclei is started with its own update check, telemetry and the public
 * Interactsh client all disabled: nothing it does reaches the network except
 * the scan itself, matching every other bundled engine's standalone
 * behaviour. Out-of-band templates that need a callback server are skipped
 * until Open Suite's own OAST client is wired in as their callback instead
 * of the public one.
 */
public final class NucleiEngine {

    private static final String BUNDLE_BIN = "/opensuite/nuclei/nuclei-bin.zip";
    private static final String BUNDLE_TEMPLATES = "/opensuite/nuclei/templates.zip";
    private static final String BUNDLE_VERSION = "/opensuite/nuclei/VERSION";

    private String binary;        // resolved path to the binary, once known
    private Path templatesDir;    // resolved templates directory, once known
    private final boolean bundled;

    private NucleiEngine(String binary, Path templatesDir, boolean bundled) {
        this.binary = binary;
        this.templatesDir = templatesDir;
        this.bundled = bundled;
    }

    private static NucleiEngine shared;
    private static boolean sharedResolved;

    /** The one engine instance for the whole app, like {@link opensuite.engine.ZapEngine#shared()}. */
    public static synchronized NucleiEngine shared() {
        if (!sharedResolved) {
            sharedResolved = true;
            shared = locate();
        }
        return shared;
    }

    /** Find a dev-fetched engine on disk, or note the one embedded in this jar, or null. */
    public static NucleiEngine locate() {
        String cwd = System.getProperty("user.dir", ".");
        Path devBin = Path.of(cwd, "engine", "nuclei", binName());
        Path devTemplates = Path.of(cwd, "engine", "nuclei-templates");
        if (Files.isRegularFile(devBin) && Files.isDirectory(devTemplates)) {
            return new NucleiEngine(devBin.toString(), devTemplates, false);
        }
        if (NucleiEngine.class.getResource(BUNDLE_BIN) != null) return new NucleiEngine(null, null, true);
        return null;
    }

    public boolean available() { return binary != null || bundled; }

    /** The engine this build will run, for the about box. */
    public static String describe() {
        String cwd = System.getProperty("user.dir", ".");
        Path devVersion = Path.of(cwd, "engine", "nuclei", "VERSION");
        if (Files.isRegularFile(devVersion)) {
            try { return "Nuclei " + Files.readString(devVersion).trim(); } catch (IOException ignore) { }
        }
        String bundled = readResource(BUNDLE_VERSION);
        if (bundled != null) {
            int plus = bundled.indexOf('+');
            return "Nuclei " + (plus >= 0 ? bundled.substring(0, plus) : bundled);
        }
        return "Nuclei (none found: run fetch-nuclei.sh or use a release build)";
    }

    private static String binName() {
        return System.getProperty("os.name", "").toLowerCase(Locale.ROOT).contains("win") ? "nuclei.exe" : "nuclei";
    }

    // ---------------------------------------------------------- extraction

    private static Path extractDir() {
        return Path.of(System.getProperty("user.home", "."), ".opensuite", "nuclei");
    }

    /**
     * Unpack the embedded binary and templates to {@code ~/.opensuite/nuclei}
     * once, reusing an existing extraction when its version marker (binary
     * version + templates version) matches the bundled one.
     */
    private synchronized void ensureExtracted() throws IOException {
        if (binary != null && templatesDir != null) return;
        Path dir = extractDir();
        String want = readResource(BUNDLE_VERSION);
        Path bin = dir.resolve(binName());
        Path templates = dir.resolve("templates");
        Path marker = dir.resolve(".version");
        boolean upToDate = Files.isRegularFile(bin) && Files.isDirectory(templates)
                && want != null && want.equals(readMarker(marker));
        if (!upToDate) {
            extractZip(BUNDLE_BIN, dir);
            extractZip(BUNDLE_TEMPLATES, templates);
            if (!binName().endsWith(".exe")) {
                try {
                    Files.setPosixFilePermissions(bin,
                            java.nio.file.attribute.PosixFilePermissions.fromString("rwxr-xr-x"));
                } catch (UnsupportedOperationException ignore) {
                    // Windows: no POSIX permission bits to set.
                }
            }
            if (want != null) Files.writeString(marker, want);
        }
        if (!Files.isRegularFile(bin)) throw new IOException("Nuclei extraction produced no binary");
        binary = bin.toString();
        templatesDir = templates;
    }

    private static void extractZip(String resource, Path dest) throws IOException {
        Files.createDirectories(dest);
        try (InputStream in = NucleiEngine.class.getResourceAsStream(resource)) {
            if (in == null) throw new IOException("Missing bundled resource " + resource);
            try (ZipInputStream zis = new ZipInputStream(in)) {
                ZipEntry e;
                while ((e = zis.getNextEntry()) != null) {
                    Path out = dest.resolve(e.getName()).normalize();
                    if (!out.startsWith(dest)) continue;   // guard against zip-slip
                    if (e.isDirectory()) {
                        Files.createDirectories(out);
                    } else {
                        Files.createDirectories(out.getParent());
                        try (OutputStream os = Files.newOutputStream(out)) { zis.transferTo(os); }
                    }
                }
            }
        }
    }

    private static String readMarker(Path marker) {
        try { return Files.readString(marker).trim(); } catch (IOException e) { return null; }
    }

    private static String readResource(String name) {
        try (InputStream in = NucleiEngine.class.getResourceAsStream(name)) {
            return in == null ? null : new String(in.readAllBytes(), StandardCharsets.UTF_8).trim();
        } catch (IOException e) { return null; }
    }

    // ------------------------------------------------------------- running

    /**
     * Run nuclei against one target and report each match as it is parsed,
     * through {@code onIssue}, so a caller can show progress rather than
     * waiting for the whole scan to finish. Blocks until the process exits
     * or {@code timeoutSeconds} elapses, whichever comes first.
     *
     * @param proxyPort when non-null, nuclei's own requests are routed
     *                  through Open Suite's proxy on this port, so they are
     *                  scope-checked and recorded like any other traffic.
     */
    public void scan(String targetUrl, Integer proxyPort, int timeoutSeconds, Consumer<Issue> onIssue)
            throws IOException, InterruptedException {
        scan(targetUrl, proxyPort, timeoutSeconds, null, onIssue);
    }

    /**
     * As {@link #scan(String, Integer, int, Consumer)}, but restricted to the
     * given comma-separated nuclei {@code -severity} list (e.g. from
     * {@link opensuite.engine.ScanConfig#nucleiSeverities()}), or every
     * severity when {@code severities} is null or blank.
     */
    public void scan(String targetUrl, Integer proxyPort, int timeoutSeconds, String severities, Consumer<Issue> onIssue)
            throws IOException, InterruptedException {
        if (!available()) throw new IOException("Nuclei is not available in this build");
        ensureExtracted();

        List<String> command = new ArrayList<>();
        command.add(binary);
        command.add("-target"); command.add(targetUrl);
        command.add("-templates"); command.add(templatesDir.toString());
        command.add("-jsonl");
        command.add("-silent");
        command.add("-no-color");
        // The matched request/response are included by default (-irr/-omit-raw
        // only turn that off); nothing to pass to get them.
        command.add("-duc");                  // disable the update check: no runtime network call beyond the scan
        command.add("-ni");                   // disable the public Interactsh client
        command.add("-disable-clustering");
        if (severities != null && !severities.isBlank()) {
            command.add("-severity");
            command.add(severities);
        }
        if (proxyPort != null) {
            command.add("-proxy");
            command.add("http://127.0.0.1:" + proxyPort);
        }

        ProcessBuilder builder = new ProcessBuilder(command).redirectErrorStream(false);
        Process process = builder.start();
        process.getOutputStream().close();

        Thread errReader = Thread.ofVirtual().start(() -> {
            try (InputStream err = process.getErrorStream()) { err.readAllBytes(); }
            catch (IOException ignored) { }
        });

        try (BufferedReader reader = new BufferedReader(
                new InputStreamReader(process.getInputStream(), StandardCharsets.UTF_8))) {
            String line;
            while ((line = reader.readLine()) != null) {
                line = line.strip();
                if (line.isEmpty()) continue;
                try {
                    Issue issue = mapResult(JsonValue.parse(line));
                    if (issue != null) onIssue.accept(issue);
                } catch (RuntimeException parseFailure) {
                    Debug.log("nuclei: could not parse a result line: " + parseFailure);
                }
            }
        }

        boolean finished = process.waitFor(timeoutSeconds, TimeUnit.SECONDS);
        if (!finished) kill(process);
        errReader.join(2000);
    }

    private static void kill(Process process) {
        process.descendants().forEach(ProcessHandle::destroyForcibly);
        process.destroyForcibly();
    }

    // -------------------------------------------------- result -> Issue mapping

    /** Translate one nuclei JSONL result line into an Open Suite {@link Issue}, or null when it cannot be mapped. */
    static Issue mapResult(JsonValue r) {
        if (r == null || !r.isObject()) return null;
        JsonValue info = r.get("info");
        String name = ZapApi.str(info, "name");
        if (name == null || name.isEmpty()) name = ZapApi.str(r, "template-id");
        if (name == null || name.isEmpty()) return null;

        // "matched-at" is a full URL for http-protocol templates. "host" is not:
        // it is the bare target nuclei was given, with no scheme, so a result
        // lacking "matched-at" (a non-http protocol template) is rebuilt from
        // "scheme"/"host"/"port" instead of being dropped.
        String target = ZapApi.str(r, "matched-at");
        if (target == null) target = syntheticUrl(r);
        if (target == null) return null;
        HttpService svc = HttpService.parse(target);
        if (svc == null) return null;

        Issue.Builder b = Issue.builder(name)
                .severity(severity(ZapApi.str(info, "severity")))
                // Nuclei has no separate confidence signal of its own: a template
                // match is a deterministic rule firing, not a probabilistic guess,
                // so Firm (not Certain) reflects that template quality still varies.
                .confidence(Issue.Confidence.FIRM)
                .service(svc)
                .path(pathOf(target))
                .detail(nz(ZapApi.str(info, "description")))
                .references(references(info))
                .tags(tags(info))
                .cwe(firstCwe(info))
                .dedupe(Issue.Dedupe.PATH);

        String templateId = nz(ZapApi.str(r, "template-id"));
        if (!templateId.isEmpty()) b.evidence("nuclei template: " + templateId);

        String request = ZapApi.str(r, "request");
        String response = ZapApi.str(r, "response");
        if (request != null) b.request(new HttpMessage(request.getBytes(StandardCharsets.UTF_8)));
        if (response != null) b.response(new HttpMessage(response.getBytes(StandardCharsets.UTF_8)));

        Issue made = b.build();
        made.setEngine("nuclei");
        return made;
    }

    /** Builds "scheme://host:port" from a result's own fields, when it has no "matched-at". */
    private static String syntheticUrl(JsonValue r) {
        String host = ZapApi.str(r, "host");
        if (host == null || host.isEmpty()) return null;
        String scheme = ZapApi.str(r, "scheme");
        if (scheme == null || scheme.isEmpty()) scheme = "http";
        String port = ZapApi.str(r, "port");
        boolean defaultPort = port == null || port.isEmpty()
                || ("http".equals(scheme) && port.equals("80")) || ("https".equals(scheme) && port.equals("443"));
        return scheme + "://" + host + (defaultPort ? "" : ":" + port);
    }

    private static Issue.Severity severity(String s) {
        if (s == null) return Issue.Severity.INFORMATION;
        return switch (s.trim().toLowerCase(Locale.ROOT)) {
            case "critical", "high" -> Issue.Severity.HIGH;
            case "medium" -> Issue.Severity.MEDIUM;
            case "low" -> Issue.Severity.LOW;
            default -> Issue.Severity.INFORMATION;   // "info", "unknown"
        };
    }

    private static List<String> tags(JsonValue info) {
        JsonValue tags = info == null ? null : info.get("tags");
        if (tags == null || !tags.isArray()) return List.of();
        List<String> out = new ArrayList<>();
        for (JsonValue t : tags.asArray()) if (t.isString()) out.add(t.asString());
        return out;
    }

    private static String references(JsonValue info) {
        JsonValue refs = info == null ? null : info.get("reference");
        if (refs == null || !refs.isArray()) return "";
        StringBuilder sb = new StringBuilder();
        for (JsonValue ref : refs.asArray()) {
            if (!ref.isString()) continue;
            if (sb.length() > 0) sb.append('\n');
            sb.append(ref.asString());
        }
        return sb.toString();
    }

    private static int firstCwe(JsonValue info) {
        JsonValue classification = info == null ? null : info.get("classification");
        JsonValue ids = classification == null ? null : classification.get("cwe-id");
        if (ids == null || !ids.isArray() || ids.asArray().isEmpty()) return -1;
        JsonValue first = ids.at(0);
        if (first == null || !first.isString()) return -1;
        try { return Integer.parseInt(first.asString().replaceAll("(?i)cwe-", "").trim()); }
        catch (NumberFormatException e) { return -1; }
    }

    private static String pathOf(String url) {
        try {
            URI u = URI.create(url);
            String p = u.getRawPath();
            if (p == null || p.isEmpty()) p = "/";
            if (u.getRawQuery() != null) p += "?" + u.getRawQuery();
            return p;
        } catch (Exception e) {
            return "/";
        }
    }

    private static String nz(String s) { return s == null ? "" : s; }
}
