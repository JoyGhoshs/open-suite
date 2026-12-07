package opensuite.agent;

import opensuite.agent.AgentTool.Effect;
import opensuite.core.HttpService;
import opensuite.core.Scope;
import opensuite.core.SuiteContext;
import opensuite.spider.Cdp.JsonValue;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.concurrent.TimeUnit;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

final class CommandTools {
    private static final int MAX_ARGS = 64;
    private static final int MAX_ARG_CHARS = 4000;
    private static final int OUTPUT_BYTES = 400_000;
    private static final int HEAD_CHARS = 12_000;
    private static final int TAIL_CHARS = 8_000;
    private static final int DEFAULT_TIMEOUT = 120;
    private static final int MAX_TIMEOUT = 900;

    private static final Set<String> WRAPPERS = Set.of("sh", "bash", "zsh", "dash", "fish", "ksh", "csh", "tcsh", "cmd", "powershell", "pwsh",
            "python", "python2", "python3", "perl", "ruby", "node", "nodejs", "php", "lua", "env", "xargs", "sudo", "su", "doas", "nohup",
            "eval", "exec", "busybox", "wsl", "start", "osascript", "java", "deno", "bun");
    private static final Set<String> FILE_SUFFIXES = Set.of("txt", "json", "xml", "html", "htm", "log", "lst", "csv", "yaml", "yml", "conf",
            "out", "pem", "crt", "key", "py", "sh", "js", "md", "gz", "zip", "tar", "bin", "cfg", "ini", "jpg", "png", "pdf", "sql", "db",
            "php", "asp", "aspx", "jsp", "css", "svg", "ico", "map", "pcap", "har", "list", "wordlist", "dic");
    private static final Pattern URL = Pattern.compile("[A-Za-z][A-Za-z0-9+.-]*://[^\\s'\"<>]+");
    private static final Pattern IPV4 = Pattern.compile("(\\d{1,3}(?:\\.\\d{1,3}){3})(?::(\\d{1,5}))?(/\\d{1,2})?");
    private static final Pattern HOST = Pattern.compile("((?:[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?\\.)+[A-Za-z]{2,})(?::(\\d{1,5}))?");
    private static final Pattern SECRET_NAME = Pattern.compile("(?i).*(KEY|TOKEN|SECRET|PASSWORD|PASSWD|CREDENTIAL).*");

    private CommandTools() { }

    static List<AgentTool> create(SuiteContext context, Path workspace) {
        return List.of(runCommandTool(context, workspace), checkProgramsTool());
    }

    private static AgentTool checkProgramsTool() {
        String schema = "{\"type\":\"object\",\"properties\":{\"programs\":{\"type\":\"array\",\"maxItems\":30,"
                + "\"items\":{\"type\":\"string\",\"maxLength\":80}}},\"required\":[\"programs\"],\"additionalProperties\":false}";
        return new AgentTool("check_programs", "Check programs",
                "Reports which command-line programs are installed on the operator's machine, for example nmap, ffuf, nuclei, sqlmap, curl.",
                Effect.READ, schema, args -> {
                    JsonValue list = args.get("programs");
                    if (list == null || !list.isArray()) throw new IllegalArgumentException("programs must be a list of names.");
                    StringBuilder out = new StringBuilder("{\"programs\":{");
                    boolean first = true;
                    for (JsonValue item : list.asArray()) {
                        if (!item.isString()) throw new IllegalArgumentException("programs must be strings.");
                        String name = item.asString();
                        Path found = bareName(name) ? resolve(name) : null;
                        if (!first) out.append(',');
                        first = false;
                        out.append(AgentHttp.quote(name)).append(':').append(found == null ? "null" : AgentHttp.quote(found.toString()));
                    }
                    return out.append("}}").toString();
                });
    }

    private static AgentTool runCommandTool(SuiteContext context, Path workspace) {
        String schema = "{\"type\":\"object\",\"properties\":{"
                + "\"program\":{\"type\":\"string\",\"maxLength\":80,\"description\":\"Program name found on PATH, for example nmap. No path, no shell.\"},"
                + "\"args\":{\"type\":\"array\",\"maxItems\":" + MAX_ARGS + ",\"items\":{\"type\":\"string\",\"maxLength\":" + MAX_ARG_CHARS + "},"
                + "\"description\":\"Arguments passed as is. There is no shell, so pipes, redirects and wildcards do not work.\"},"
                + "\"timeoutSeconds\":{\"type\":\"integer\",\"minimum\":1,\"maximum\":" + MAX_TIMEOUT + "}},"
                + "\"required\":[\"program\"],\"additionalProperties\":false}";
        return new AgentTool("run_command", "Run command",
                "Runs an installed command-line security tool such as nmap, ffuf, nuclei, sqlmap or curl on the operator's machine and returns its output. "
                        + "Every target host or URL in the arguments must be inside the project scope, network ranges are refused, and shells and "
                        + "interpreters cannot be started. The operator approves each run. The working folder is the agent workspace.",
                Effect.EXEC, schema, args -> {
                    ToolRegistry.ToolArgs.noUnknown(args, Set.of("program", "args", "timeoutSeconds"));
                    String program = ToolRegistry.ToolArgs.text(args, "program", 80, true).strip();
                    if (!bareName(program)) throw new IllegalArgumentException("program must be a plain program name found on PATH.");
                    String base = program.toLowerCase(Locale.ROOT).replaceAll("\\.(exe|bat|cmd|com)$", "");
                    if (WRAPPERS.contains(base)) {
                        throw new TargetTools.Refused("Shells, interpreters and wrappers cannot be started because they hide targets from the scope check.");
                    }
                    List<String> argv = new ArrayList<>();
                    JsonValue list = args.get("args");
                    if (list != null) {
                        if (!list.isArray() || list.asArray().size() > MAX_ARGS) throw new IllegalArgumentException("args must be a list of up to " + MAX_ARGS + " strings.");
                        for (JsonValue item : list.asArray()) {
                            if (!item.isString() || item.asString().length() > MAX_ARG_CHARS || item.asString().indexOf('\0') >= 0) {
                                throw new IllegalArgumentException("each argument must be a string without NUL.");
                            }
                            argv.add(item.asString());
                        }
                    }
                    int timeout = ToolRegistry.ToolArgs.integer(args, "timeoutSeconds", DEFAULT_TIMEOUT, 1, MAX_TIMEOUT);
                    int targets = checkTargets(context, argv);
                    Path executable = resolve(program);
                    if (executable == null) throw new IOException(program + " is not installed or not on PATH. Use check_programs to see what is available.");
                    Path folder = workspace.resolve("commands");
                    Files.createDirectories(folder);
                    return execute(executable, program, argv, folder, timeout, targets);
                });
    }

    static int checkTargets(SuiteContext context, List<String> argv) throws IOException {
        int targets = 0;
        for (String arg : argv) {
            Matcher urls = URL.matcher(arg);
            while (urls.find()) {
                URI uri;
                try {
                    uri = URI.create(urls.group().replaceAll("[),.;]+$", ""));
                } catch (IllegalArgumentException e) {
                    throw new TargetTools.Refused("An argument contains a URL that could not be checked against the scope.");
                }
                String scheme = uri.getScheme().toLowerCase(Locale.ROOT);
                if (!scheme.equals("http") && !scheme.equals("https")) {
                    throw new TargetTools.Refused("Only http and https URLs are allowed in arguments, found " + scheme + ".");
                }
                if (uri.getHost() == null) throw new TargetTools.Refused("An argument contains a URL without a host.");
                boolean secure = scheme.equals("https");
                int port = uri.getPort() == -1 ? (secure ? 443 : 80) : uri.getPort();
                String path = uri.getRawPath() == null || uri.getRawPath().isEmpty() ? "/" : uri.getRawPath();
                TargetTools.requireScope(context, new HttpService(stripBrackets(uri.getHost()), port, secure), path);
                targets++;
            }
            if (URL.matcher(arg).find()) continue;
            for (String candidate : candidates(arg)) {
                Matcher ip = IPV4.matcher(candidate);
                if (ip.matches()) {
                    if (ip.group(3) != null) throw new TargetTools.Refused("Network ranges are not allowed. Test one in-scope host at a time.");
                    requireHost(context, ip.group(1), ip.group(2));
                    targets++;
                    continue;
                }
                Matcher host = HOST.matcher(candidate);
                if (host.matches() && !looksLikeFile(host.group(1))) {
                    requireHost(context, host.group(1), host.group(2));
                    targets++;
                }
            }
        }
        return targets;
    }

    private static List<String> candidates(String arg) {
        List<String> out = new ArrayList<>();
        out.add(arg.strip());
        int eq = arg.indexOf('=');
        if (eq > 0) out.add(arg.substring(eq + 1).strip());
        int at = arg.lastIndexOf('@');
        if (at >= 0) out.add(arg.substring(at + 1).strip());
        for (String piece : arg.split("[,\\s]+")) if (!piece.isEmpty() && !piece.equals(arg)) out.add(piece);
        return out;
    }

    private static boolean looksLikeFile(String host) {
        int dot = host.lastIndexOf('.');
        return dot >= 0 && FILE_SUFFIXES.contains(host.substring(dot + 1).toLowerCase(Locale.ROOT));
    }

    private static void requireHost(SuiteContext context, String host, String portText) throws IOException {
        Scope scope = context.scope();
        if (scope.isEmpty()) {
            throw new TargetTools.Refused("The project scope is empty. The operator must define a scope before any target is contacted.");
        }
        boolean allowed;
        if (portText != null) {
            int port = Integer.parseInt(portText);
            boolean secure = port == 443 || port == 8443;
            allowed = scope.isInScope(new HttpService(host, port, secure), "/");
        } else {
            allowed = scope.isInScope(new HttpService(host, 443, true), "/") || scope.isInScope(new HttpService(host, 80, false), "/");
        }
        if (!allowed) throw new TargetTools.Refused("Out of scope: " + host + ". Commands are limited to the project scope.");
    }

    private static String stripBrackets(String host) {
        return host.startsWith("[") && host.endsWith("]") ? host.substring(1, host.length() - 1) : host;
    }

    private static boolean bareName(String name) {
        return !name.isBlank() && !name.startsWith("-") && name.indexOf('/') < 0 && name.indexOf('\\') < 0
                && name.indexOf(':') < 0 && name.indexOf('\0') < 0 && name.matches("[A-Za-z0-9._+-]+");
    }

    static Path resolve(String program) {
        String path = System.getenv("PATH");
        if (path == null) return null;
        boolean windows = System.getProperty("os.name", "").toLowerCase(Locale.ROOT).contains("win");
        List<String> suffixes = new ArrayList<>();
        suffixes.add("");
        if (windows) for (String ext : new String[]{".exe", ".cmd", ".bat", ".com"}) suffixes.add(ext);
        for (String dir : path.split(java.io.File.pathSeparator)) {
            if (dir.isBlank()) continue;
            for (String suffix : suffixes) {
                try {
                    Path candidate = Path.of(dir, program + suffix);
                    if (Files.isRegularFile(candidate) && Files.isExecutable(candidate)) return candidate;
                } catch (RuntimeException ignored) {
                }
            }
        }
        return null;
    }

    private static String execute(Path executable, String program, List<String> argv, Path folder, int timeout, int targets)
            throws IOException, InterruptedException {
        List<String> command = new ArrayList<>();
        command.add(executable.toString());
        command.addAll(argv);
        ProcessBuilder builder = new ProcessBuilder(command).directory(folder.toFile()).redirectErrorStream(true);
        builder.environment().keySet().removeIf(name -> SECRET_NAME.matcher(name).matches());
        long started = System.currentTimeMillis();
        Process process = builder.start();
        process.getOutputStream().close();
        var captured = new ByteArrayOutputStream();
        var truncated = new boolean[1];
        Thread reader = Thread.ofVirtual().start(() -> {
            try (InputStream in = process.getInputStream()) {
                byte[] buffer = new byte[8192];
                int read;
                while ((read = in.read(buffer)) >= 0) {
                    synchronized (captured) {
                        int room = OUTPUT_BYTES - captured.size();
                        if (room > 0) captured.write(buffer, 0, Math.min(room, read));
                        if (read > room) truncated[0] = true;
                    }
                }
            } catch (IOException ignored) {
            }
        });
        boolean finished;
        try {
            finished = process.waitFor(timeout, TimeUnit.SECONDS);
        } catch (InterruptedException e) {
            kill(process);
            throw e;
        }
        if (!finished) kill(process);
        reader.join(2000);
        String text;
        synchronized (captured) {
            text = new String(captured.toByteArray(), StandardCharsets.UTF_8);
        }
        boolean clipped = truncated[0];
        if (text.length() > HEAD_CHARS + TAIL_CHARS) {
            text = text.substring(0, HEAD_CHARS) + "\n... " + (text.length() - HEAD_CHARS - TAIL_CHARS) + " characters omitted ...\n"
                    + text.substring(text.length() - TAIL_CHARS);
            clipped = true;
        }
        return "{\"program\":" + AgentHttp.quote(program) + ",\"exitCode\":" + (finished ? process.exitValue() : -1)
                + ",\"timedOut\":" + !finished + ",\"millis\":" + (System.currentTimeMillis() - started)
                + ",\"targetsChecked\":" + targets + ",\"truncated\":" + clipped + ",\"output\":" + AgentHttp.quote(text) + "}";
    }

    private static void kill(Process process) {
        process.descendants().forEach(ProcessHandle::destroyForcibly);
        process.destroyForcibly();
    }
}
