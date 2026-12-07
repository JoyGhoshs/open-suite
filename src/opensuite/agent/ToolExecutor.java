package opensuite.agent;

import opensuite.core.ToolSet;
import opensuite.spider.Cdp.JsonValue;

import java.util.function.Consumer;
import java.util.function.Supplier;

public final class ToolExecutor {

    public static final class Denied extends IllegalStateException {
        public Denied(String message) { super(message); }
    }

    private final ToolRegistry registry;
    private final Supplier<ToolPermissions> permissions;
    private final ApprovalBroker broker;
    private final String origin;
    private final Consumer<String> log;

    private ToolExecutor(ToolRegistry registry, ApprovalBroker broker, String origin, Consumer<String> log,
                         Supplier<ToolPermissions> permissions) {
        this.registry = registry;
        this.permissions = permissions;
        this.broker = broker;
        this.origin = origin;
        this.log = log;
    }

    public ToolExecutor(ToolRegistry registry, Supplier<AgentPolicy> policy, ApprovalBroker broker,
                        String origin, Consumer<String> log) {
        this(registry, broker, origin, log, () -> ToolPermissions.forAgent(policy.get()));
    }

    public static ToolExecutor withPermissions(ToolRegistry registry, Supplier<ToolPermissions> permissions,
                                               ApprovalBroker broker, String origin, Consumer<String> log) {
        return new ToolExecutor(registry, broker, origin, log, permissions);
    }

    public String execute(String name, String argumentsJson, String reason) throws Exception {
        if (Thread.currentThread().isInterrupted()) throw new InterruptedException();
        AgentTool tool = registry.find(name);
        if (tool == null) throw new ToolSet.UnknownTool();
        ToolPermissions current = permissions.get();
        ToolPermissions.Mode mode = current.mode(tool);
        if (mode == ToolPermissions.Mode.OFF) {
            note("Disabled: " + name);
            throw new Denied("This tool is turned off in the permissions.");
        }
        String reasonText = reason == null || reason.isBlank() ? "No reason was given." : reason.strip();
        String arguments = argumentsJson == null || argumentsJson.isBlank() ? "{}" : argumentsJson;
        if (mode == ToolPermissions.Mode.ASK) {
            ApprovalBroker.Decision decision = broker.decide(new ApprovalBroker.Request(
                    tool.name(), tool.title(), tool.effect().label(), reasonText, arguments, origin, tool.effect().name()));
            if (decision == ApprovalBroker.Decision.DENY) {
                note("Denied by the operator: " + name);
                throw new Denied("The operator denied this call or approval timed out.");
            }
            if (decision == ApprovalBroker.Decision.ALLOW_ALWAYS) current.set(tool.name(), ToolPermissions.Mode.AUTO);
            note("Approved: " + name);
        }
        if (Thread.currentThread().isInterrupted()) throw new InterruptedException();
        try {
            String result = registry.call(name, JsonValue.parseStrict(arguments));
            note("Ran " + name);
            return result;
        } catch (Exception e) {
            note("Failed " + name);
            throw e;
        }
    }

    private void note(String message) {
        if (log != null) log.accept(message);
    }
}
