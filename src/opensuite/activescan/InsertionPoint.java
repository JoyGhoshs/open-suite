package opensuite.activescan;

import opensuite.core.Bytes;
import opensuite.core.HttpMessage;
import opensuite.core.Param;

import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;

/**
 * One place in a captured request that a check can substitute a payload
 * into: a query parameter, a form field, a JSON or XML leaf, a cookie or a
 * multipart field. Built directly on {@link HttpMessage#parameters()}, so
 * every {@link ActiveCheck} gets every surface that enumerator already
 * finds, for free, instead of each check parsing requests on its own.
 */
public final class InsertionPoint {

    private final HttpMessage original;
    private final Param param;

    public InsertionPoint(HttpMessage original, Param param) {
        this.original = original;
        this.param = param;
    }

    public String name()        { return param.name(); }
    public Param.Type type()    { return param.type(); }
    public String baseValue()   { return param.value(); }
    public HttpMessage request() { return original; }

    /**
     * A copy of the original request with this point's value replaced by
     * {@code payload}, encoded for the syntax it sits in (URL/form
     * percent-encoding, JSON string escaping, XML entity escaping), with
     * Content-Length corrected to match.
     */
    public HttpMessage apply(String payload) {
        byte[] insert = Bytes.bytes(encode(payload));
        byte[] raw = original.raw();
        int oldLen = param.valueEnd() - param.valueStart();
        byte[] out = new byte[raw.length - oldLen + insert.length];
        System.arraycopy(raw, 0, out, 0, param.valueStart());
        System.arraycopy(insert, 0, out, param.valueStart(), insert.length);
        System.arraycopy(raw, param.valueEnd(), out, param.valueStart() + insert.length, raw.length - param.valueEnd());
        HttpMessage made = new HttpMessage(out);
        made.updateContentLength();
        return made;
    }

    private String encode(String payload) {
        return switch (param.type()) {
            case URL, BODY -> URLEncoder.encode(payload, StandardCharsets.UTF_8);
            case JSON -> payload.replace("\\", "\\\\").replace("\"", "\\\"");
            case XML -> payload.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;");
            // Cookies and multipart fields sit at this offset as plain text,
            // with no syntax of their own to escape here; a payload that would
            // break the surrounding framing (e.g. a ';' in a cookie value) is
            // each check's own concern, not this substitution's.
            case COOKIE, MULTIPART, HEADER -> payload;
        };
    }

    @Override public String toString() { return param.typeLabel() + " " + param.name(); }
}
