package opensuite.agent;

import java.util.List;

public interface AgentObserver {

    enum Outcome { OK, DENIED, FAILED }

    record PlanItem(String text, String status) { }

    default void assistant(String text) { }

    default void toolStarted(String id, String name, String arguments) { }

    default void toolFinished(String id, String name, Outcome outcome, String text, long millis) { }

    default void plan(List<PlanItem> items) { }

    default void budget(int used, int allowed) { }

    default void note(String text) { }
    default void subagent(String name, String state, String detail) { }

    AgentObserver NONE = new AgentObserver() { };
}
