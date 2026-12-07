package opensuite.ui;

import opensuite.agent.AgentPolicy;
import opensuite.agent.Attachments;
import opensuite.agent.PolicyToolSet;
import opensuite.agent.ToolPermissions;
import opensuite.agent.ToolRegistry;
import opensuite.core.SuiteContext;
import opensuite.core.TriageMcpHttpServer;
import opensuite.core.TriageSummary;
import opensuite.spider.Cdp.JsonValue;

import javax.swing.BorderFactory;
import javax.swing.JButton;
import javax.swing.JComboBox;
import javax.swing.JLabel;
import javax.swing.JOptionPane;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JTextArea;
import javax.swing.JTextField;
import javax.swing.JPopupMenu;
import javax.swing.JMenuItem;
import javax.swing.SwingWorker;
import java.awt.BorderLayout;
import java.awt.FlowLayout;
import java.awt.Toolkit;
import java.awt.datatransfer.StringSelection;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.stream.Collectors;
import java.time.Duration;

public final class McpTool implements opensuite.core.ToolModule {
    private static final String INTRO = "Start the loopback MCP server, then point any MCP client (Claude Code, VS Code, Cursor, "
            + "or your own harness) at it. The client can use the same tools as the Agent tab: read findings, history and the site map, "
            + "send requests and start scans inside the project scope, record findings, and write reports.\n\n"
            + "Only connect trusted clients. Tools that disclose project data, contact a target or change the project ask for your approval "
            + "in this app unless you allow them below. Requests outside the project scope are always refused.";
    private final JPanel panel = new JPanel(new BorderLayout(12, 12));
    private final JLabel status = new JLabel("MCP server is stopped");
    private final JTextArea output = new JTextArea();
    private final JButton start = new JButton("Start MCP server");
    private final JButton stop = new JButton("Stop MCP server");
    private final JButton connect = new JButton("Connect in-app client");
    private final JButton copyConfig = new JButton("Copy client config");
    private final JTextArea activity = new JTextArea();
    private final JTextField portField = Ui.field("0", 6);
    private final ToolPermissions permissions = ToolPermissions.forMcp(AgentPolicy.HITL);
    private final Attachments attachments;
    private final JPanel pagesHolder = new JPanel(new BorderLayout());
    private final Path workspace;
    private final ApprovalDialog approvals;
    private ToolRegistry registry;
    private TriageMcpHttpServer server;

    public McpTool(Path workspace) {
        this(workspace, new Attachments());
    }

    public McpTool(Path workspace, Attachments attachments) {
        this.workspace = workspace.toAbsolutePath().normalize();
        this.attachments = attachments;
        approvals = new ApprovalDialog(panel, this.workspace);
        panel.setBorder(BorderFactory.createEmptyBorder(18, 20, 18, 20));
        JPanel top = new JPanel(new BorderLayout(8, 8));
        JLabel title = new JLabel("Model Context Protocol");
        title.setFont(Ui.HEADING);
        top.add(title, BorderLayout.NORTH);
        top.add(status, BorderLayout.CENTER);
        JPanel portRow = new JPanel(new FlowLayout(FlowLayout.LEADING));
        portRow.add(new JLabel("Port (0 picks a free one)"));
        portRow.add(portField);
        top.add(portRow, BorderLayout.SOUTH);
        panel.add(top, BorderLayout.NORTH);

        output.setEditable(false);
        output.setLineWrap(true);
        output.setWrapStyleWord(true);
        output.setText(INTRO);
        activity.setEditable(false);
        activity.setLineWrap(true);
        activity.setFont(Ui.MONO);
        javax.swing.JTabbedPane pages = new javax.swing.JTabbedPane();
        pages.addTab("Overview", new JScrollPane(output));
        pages.addTab("Activity", new JScrollPane(activity));
        pagesHolder.add(pages, BorderLayout.CENTER);
        panel.add(pagesHolder, BorderLayout.CENTER);

        JPanel buttons = new JPanel(new FlowLayout(FlowLayout.LEADING));
        buttons.add(start);
        buttons.add(stop);
        buttons.add(connect);
        buttons.add(copyConfig);
        panel.add(buttons, BorderLayout.SOUTH);
        stop.setEnabled(false);
        connect.setEnabled(false);
        copyConfig.setEnabled(false);
        start.addActionListener(e -> startServer());
        stop.addActionListener(e -> stopServer());
        connect.addActionListener(e -> connectClient());
        copyConfig.addActionListener(e -> showConfigMenu());
    }

    @Override public String name() { return "MCP"; }
    @Override public Tab[] tabs() { return new Tab[]{new Tab("MCP", panel)}; }
    @Override public void init(SuiteContext ctx) {
        registry = ToolRegistry.full(ctx, workspace, attachments);
        ToolPermissionsPanel permissionPage = new ToolPermissionsPanel(registry, permissions);
        javax.swing.JTabbedPane pages = (javax.swing.JTabbedPane) pagesHolder.getComponent(0);
        pages.addTab("Permissions", ToolPermissionsPanel.framed(permissionPage));
    }

    private void log(String line) {
        javax.swing.SwingUtilities.invokeLater(() -> {
            activity.append(java.time.LocalTime.now().withNano(0) + "  " + line + "\n");
            activity.setCaretPosition(activity.getDocument().getLength());
        });
    }

    private void startServer() {
        if (server != null || registry == null) return;
        int port;
        try {
            port = Integer.parseInt(portField.getText().strip());
            if (port < 0 || port > 65535) throw new NumberFormatException();
        } catch (NumberFormatException e) {
            JOptionPane.showMessageDialog(panel, "Use a port from 0 to 65535.", "MCP", JOptionPane.ERROR_MESSAGE);
            return;
        }
        try {
            server = new TriageMcpHttpServer(new PolicyToolSet(registry, () -> permissions, approvals, this::log), port);
            server.start();
            status.setText("Listening on " + server.endpoint() + " (loopback only; bearer token required)");
            output.setText("MCP server started. External clients can connect to this endpoint using the bearer token.\n"
                    + "The token is held only in memory; saving the copied configuration writes it to disk.\n\n"
                    + "Workspace: " + workspace + "\n\nAvailable tools: " + registry.tools().stream()
                    .map(tool -> tool.name()).collect(Collectors.joining(", ")) + "\n\nSee the Permissions page to turn tools off or allow them without a prompt, and the Activity page for each call.");
            portField.setEnabled(false);
            start.setEnabled(false);
            stop.setEnabled(true);
            connect.setEnabled(true);
            copyConfig.setEnabled(true);
        } catch (Exception e) {
            server = null;
            JOptionPane.showMessageDialog(panel, "Could not start the MCP server. The port may be in use.", "MCP", JOptionPane.ERROR_MESSAGE);
        }
    }

    private void stopServer() {
        if (server != null) server.close();
        server = null;
        status.setText("MCP server is stopped");
        output.setText(INTRO);
        portField.setEnabled(true);
        start.setEnabled(true);
        stop.setEnabled(false);
        connect.setEnabled(false);
        copyConfig.setEnabled(false);
    }

    private void connectClient() {
        TriageMcpHttpServer active = server;
        if (active == null) return;
        connect.setEnabled(false);
        output.setText("Connecting built-in MCP client…");
        new SwingWorker<String, Void>() {
            @Override protected String doInBackground() throws Exception {
                HttpClient client = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(5)).build();
                URI endpoint = URI.create(active.endpoint());
                String auth = "Bearer " + active.token();
                String session = null;
                String version = null;
                try {
                    JsonValue init = post(client, endpoint, auth, null, null,
                            "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{\"protocolVersion\":\"2025-11-25\",\"capabilities\":{},\"clientInfo\":{\"name\":\"open-suite-in-app\",\"version\":\"1.0.0\"}}}");
                    session = init.get("sessionId").asString();
                    version = init.get("protocolVersion").asString();
                    notifyInitialized(client, endpoint, auth, session, version);
                    JsonValue tools = post(client, endpoint, auth, session, version,
                            "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/list\"}");
                    JsonValue list = tools.get("result").get("tools");
                    if (list.asArray().stream().noneMatch(tool -> "get_triage_summary".equals(tool.get("name").asString()))) {
                        throw new IllegalStateException("Unexpected MCP tool list");
                    }
                    JsonValue result = post(client, endpoint, auth, session, version,
                            "{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"tools/call\",\"params\":{\"name\":\"get_triage_summary\",\"arguments\":{}}}");
                    JsonValue call = result.get("result");
                    String text = call.get("content").at(0).get("text").asString();
                    if (call.get("isError") != null && "true".equals(call.get("isError").raw())) {
                        return "Built-in MCP client connected. Counts call did not complete: " + text;
                    }
                    TriageSummary summary = TriageSummary.parse(text);
                    return "Built-in MCP client connected successfully.\n\nCurrent project finding counts:\n"
                            + "High: " + summary.high() + "\nMedium: " + summary.medium() + "\nLow: " + summary.low()
                            + "\nInformation: " + summary.information();
                } finally {
                    if (session != null) {
                        try {
                            closeSession(client, endpoint, auth, session, version);
                        } catch (Exception ignored) {
                            // The server may already be gone; the session then expires on its own.
                        }
                    }
                }
            }

            @Override protected void done() {
                if (server != active) return;
                try {
                    output.setText(get());
                } catch (Exception e) {
                    Throwable cause = e.getCause() == null ? e : e.getCause();
                    output.setText("Built-in MCP client could not complete the handshake or tool call.\n" + cause);
                }
                connect.setEnabled(true);
            }
        }.execute();
    }

    private static JsonValue post(HttpClient client, URI endpoint, String auth, String session, String version, String body) throws Exception {
        HttpRequest.Builder request = HttpRequest.newBuilder(endpoint).timeout(Duration.ofSeconds(130))
                .header("Authorization", auth)
                .header("Accept", "application/json, text/event-stream")
                .header("Content-Type", "application/json")
                .POST(HttpRequest.BodyPublishers.ofString(body, StandardCharsets.UTF_8));
        if (session != null) request.header("MCP-Session-Id", session).header("MCP-Protocol-Version", version);
        HttpResponse<String> response = client.send(request.build(), HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
        if (response.statusCode() < 200 || response.statusCode() >= 300) {
            throw new IllegalStateException("MCP endpoint returned HTTP " + response.statusCode());
        }
        if (session == null) {
            String newSession = response.headers().firstValue("MCP-Session-Id").orElseThrow();
            String responseVersion = JsonValue.parseStrict(response.body()).get("result").get("protocolVersion").asString();
            return new SessionStart(newSession, responseVersion).asJsonValue();
        }
        return JsonValue.parseStrict(response.body());
    }

    private static void notifyInitialized(HttpClient client, URI endpoint, String auth, String session, String version) throws Exception {
        HttpRequest request = HttpRequest.newBuilder(endpoint).timeout(Duration.ofSeconds(10))
                .header("Authorization", auth).header("Accept", "application/json, text/event-stream")
                .header("Content-Type", "application/json").header("MCP-Session-Id", session)
                .header("MCP-Protocol-Version", version)
                .POST(HttpRequest.BodyPublishers.ofString("{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}")).build();
        HttpResponse<Void> response = client.send(request, HttpResponse.BodyHandlers.discarding());
        if (response.statusCode() != 202) throw new IllegalStateException("MCP initialization notification returned HTTP " + response.statusCode());
    }

    private static void closeSession(HttpClient client, URI endpoint, String auth, String session, String version) throws Exception {
        HttpRequest request = HttpRequest.newBuilder(endpoint).timeout(Duration.ofSeconds(5))
                .header("Authorization", auth).header("MCP-Session-Id", session)
                .header("MCP-Protocol-Version", version).DELETE().build();
        HttpResponse<Void> response = client.send(request, HttpResponse.BodyHandlers.discarding());
        if (response.statusCode() != 204) throw new IllegalStateException("MCP session could not be closed");
    }

    private void showConfigMenu() {
        JPopupMenu menu = new JPopupMenu();
        addConfig(menu, "VS Code (mcp.json)", this::vsCodeConfig);
        addConfig(menu, "Claude Code (command)", this::claudeCodeCommand);
        addConfig(menu, "Generic JSON (url and headers)", this::genericConfig);
        menu.show(copyConfig, 0, copyConfig.getHeight());
    }

    private void addConfig(JPopupMenu menu, String label, java.util.function.Function<TriageMcpHttpServer, String> text) {
        JMenuItem item = new JMenuItem(label);
        item.addActionListener(e -> {
            TriageMcpHttpServer active = server;
            if (active == null) return;
            Toolkit.getDefaultToolkit().getSystemClipboard().setContents(new StringSelection(text.apply(active)), null);
            status.setText("Copied " + label + ". It contains a live token; do not commit it.");
        });
        menu.add(item);
    }

    private String vsCodeConfig(TriageMcpHttpServer active) {
        return "{\n  \"servers\": {\n    \"opensuite\": {\n      \"type\": \"http\",\n      \"url\": \"" + active.endpoint()
                + "\",\n      \"headers\": {\n        \"Authorization\": \"Bearer " + active.token()
                + "\"\n      }\n    }\n  }\n}";
    }

    private String claudeCodeCommand(TriageMcpHttpServer active) {
        return "claude mcp add --transport http opensuite " + active.endpoint()
                + " --header \"Authorization: Bearer " + active.token() + "\"";
    }

    private String genericConfig(TriageMcpHttpServer active) {
        return "{\n  \"mcpServers\": {\n    \"opensuite\": {\n      \"url\": \"" + active.endpoint()
                + "\",\n      \"headers\": {\n        \"Authorization\": \"Bearer " + active.token()
                + "\"\n      }\n    }\n  }\n}";
    }

    @Override public void shutdown() { stopServer(); }

    private record SessionStart(String sessionId, String protocolVersion) {
        JsonValue asJsonValue() {
            return JsonValue.parseStrict("{\"sessionId\":\"" + sessionId + "\",\"protocolVersion\":\"" + protocolVersion + "\"}");
        }
    }
}
