package opensuite.activescan;

import opensuite.core.Bytes;
import opensuite.core.HttpMessage;
import opensuite.core.Param;

import java.util.ArrayList;
import java.util.List;

/** Enumerates every {@link InsertionPoint} a native check can probe in one captured request. */
public final class InsertionPointFinder {
    private InsertionPointFinder() { }

    /**
     * Headers worth probing beyond what {@link HttpMessage#parameters()} already
     * covers (it covers the Cookie header itself, pair by pair). These are the
     * headers real applications are known to read back into queries, logs shown
     * in a page, or forwarded-for trust decisions, making them realistic SQLi/XSS
     * injection points even though they never appear in the URL or body.
     */
    private static final List<String> INJECTABLE_HEADERS = List.of(
            "User-Agent", "Referer", "X-Forwarded-For", "X-Forwarded-Host", "X-Real-IP", "Origin"
    );

    public static List<InsertionPoint> find(HttpMessage request) {
        List<InsertionPoint> out = new ArrayList<>();
        for (Param p : request.parameters()) out.add(new InsertionPoint(request, p));
        for (String name : INJECTABLE_HEADERS) {
            Param p = headerParam(request, name);
            if (p != null) out.add(new InsertionPoint(request, p));
        }
        return out;
    }

    /** Locates one header's value by its first occurrence, the same byte-offset technique {@code HttpMessage.parameters()} uses for Cookie. */
    private static Param headerParam(HttpMessage request, String name) {
        String value = request.header(name);
        if (value == null || value.isEmpty()) return null;
        byte[] raw = request.raw();
        byte[] needle = Bytes.bytes(name + ":");
        int base = Bytes.indexOfIgnoreCase(raw, needle, 0);
        if (base < 0 || base >= request.bodyOffset()) return null;
        int vstart = base + needle.length;
        while (vstart < raw.length && (raw[vstart] == ' ' || raw[vstart] == '\t')) vstart++;
        int vend = Bytes.indexOf(raw, Bytes.CRLF, vstart);
        if (vend < 0 || vend > request.bodyOffset()) vend = request.bodyOffset();
        return new Param(name, value, Param.Type.HEADER, vstart, vstart, vstart, vend);
    }
}
