package opensuite.agent;

import java.io.IOException;
import java.io.Reader;
import java.io.Writer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Properties;


public final class AgentConfig {

    /** Named presets only pick defaults; the fields stay editable. */
    public enum Preset {
        LOCAL("Local model", "openai", "http://localhost:11434/v1", "llama3.1:8b"),
        OPENAI("OpenAI", "openai", "https://api.openai.com/v1", "gpt-4o-mini"),
        ANTHROPIC("Anthropic", "anthropic", "https://api.anthropic.com/v1", "claude-sonnet-5-5"),
        CUSTOM("Custom", "openai", "", "");

        public final String label, schema, baseUrl, model;
        Preset(String label, String schema, String baseUrl, String model) {
            this.label = label;
            this.schema = schema;
            this.baseUrl = baseUrl;
            this.model = model;
        }

        @Override public String toString() { return label; }

        public static Preset of(String name) {
            for (Preset p : values()) if (p.name().equals(name)) return p;
            return CUSTOM;
        }
    }

    public String preset = Preset.CUSTOM.name();
    public String schema = "openai";
    public String baseUrl = "";
    public String model = "";
    public String apiKey = "";
    public AgentPolicy policy = AgentPolicy.AUTO;
    public final java.util.Map<String, ToolPermissions.Mode> toolModes = new java.util.LinkedHashMap<>();

    public static Path file() {
        return Path.of(System.getProperty("user.home", "."), ".opensuite", "agent.properties");
    }

    public static AgentConfig load() {
        return load(file());
    }

    static AgentConfig load(Path file) {
        AgentConfig config = new AgentConfig();
        if (!Files.isRegularFile(file)) return config;
        Properties properties = new Properties();
        try (Reader in = Files.newBufferedReader(file, StandardCharsets.UTF_8)) {
            properties.load(in);
        } catch (IOException | IllegalArgumentException e) {
            return config;
        }
        config.preset = properties.getProperty("preset", config.preset);
        config.schema = properties.getProperty("schema", config.schema);
        config.baseUrl = properties.getProperty("baseUrl", config.baseUrl);
        config.model = properties.getProperty("model", config.model);
        config.policy = AgentPolicy.of(properties.getProperty("policy"));
        for (String key : properties.stringPropertyNames()) {
            if (!key.startsWith("tool.") || key.length() > 69) continue;
            ToolPermissions.Mode mode = ToolPermissions.Mode.of(properties.getProperty(key));
            if (mode != null) config.toolModes.put(key.substring(5), mode);
        }
        return config;
    }

    public void save() throws IOException {
        save(file());
    }

    void save(Path file) throws IOException {
        if (!baseUrl.isBlank()) AgentHttp.validateBase(baseUrl);
        Files.createDirectories(file.getParent());
        Properties properties = new Properties();
        properties.setProperty("preset", preset);
        properties.setProperty("schema", schema);
        properties.setProperty("baseUrl", baseUrl);
        properties.setProperty("model", model);
        properties.setProperty("policy", policy.name());
        for (java.util.Map.Entry<String, ToolPermissions.Mode> entry : toolModes.entrySet()) {
            properties.setProperty("tool." + entry.getKey(), entry.getValue().name());
        }
        Path tmp = Files.createTempFile(file.getParent(), "agent-", ".tmp");
        try {
            try (Writer out = Files.newBufferedWriter(tmp, StandardCharsets.UTF_8)) {
                properties.store(out, "Open Suite agent settings");
            }
            Files.move(tmp, file, java.nio.file.StandardCopyOption.REPLACE_EXISTING);
        } finally {
            Files.deleteIfExists(tmp);
        }
    }

    /** A copy with the preset defaults filled in for fields the user left blank. */
    public AgentConfig resolved() {
        AgentConfig out = new AgentConfig();
        Preset p = Preset.of(preset);
        out.preset = preset;
        out.schema = schema.isBlank() ? p.schema : schema;
        out.baseUrl = stripSlash(baseUrl.isBlank() ? p.baseUrl : baseUrl);
        out.model = model.isBlank() ? p.model : model;
        out.apiKey = apiKey;
        out.policy = policy;
        out.toolModes.putAll(toolModes);
        return out;
    }

    private static String stripSlash(String url) {
        String out = url.trim();
        while (out.endsWith("/")) out = out.substring(0, out.length() - 1);
        return out;
    }
}
