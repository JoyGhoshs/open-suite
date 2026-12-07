package opensuite.activescan;

import opensuite.core.HttpClient;
import opensuite.core.HttpMessage;
import opensuite.core.Issue;

import java.util.List;

/**
 * One self-contained detection routine, applied at one {@link InsertionPoint}
 * of one captured request at a time. A check decides its own payload, sends
 * it through {@link CheckContext#send}, and returns any findings; it never
 * talks to an external scan engine.
 */
public interface ActiveCheck {

    /** A short, stable identifier, used in logs and tests; never shown to the user as-is. */
    String id();

    /**
     * Probe {@code point} and return any findings (usually zero or one).
     *
     * @param baseRequest the original, unmodified request
     * @param baseline    the unmodified request's own response, fetched once
     *                    per message and shared by every check at every
     *                    point; null when it could not be fetched
     * @param point       where in {@code baseRequest} to substitute a payload
     * @param ctx         how to send the probe and where it goes
     */
    List<Issue> run(HttpMessage baseRequest, HttpClient.Result baseline, InsertionPoint point, CheckContext ctx);
}
