package opensuite.agent;

public interface ApprovalBroker {

    enum Decision { ALLOW_ONCE, ALLOW_ALWAYS, DENY }

    record Request(String tool, String title, String effect, String reason, String arguments, String origin, String risk) {
        public Request(String tool, String title, String effect, String reason, String arguments, String origin) {
            this(tool, title, effect, reason, arguments, origin, "READ");
        }
    }

    Decision decide(Request request) throws InterruptedException;
}
