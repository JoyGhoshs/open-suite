package opensuite.agent;

import opensuite.core.HttpMessage;
import opensuite.core.HttpService;

import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;

public final class Attachments {
    public record Item(int id, HttpService service, HttpMessage request, HttpMessage response, String caption) { }

    private static final int LIMIT = 50;

    private final AtomicInteger sequence = new AtomicInteger();
    private final List<Item> items = new ArrayList<>();

    public synchronized Item add(HttpService service, HttpMessage request, HttpMessage response, String caption) {
        Item item = new Item(sequence.incrementAndGet(), service,
                request == null ? null : request.copy(), response == null ? null : response.copy(),
                caption == null ? "" : caption);
        items.add(item);
        if (items.size() > LIMIT) items.remove(0);
        return item;
    }

    public synchronized Item get(int id) {
        for (Item item : items) if (item.id() == id) return item;
        return null;
    }

    public synchronized List<Item> all() { return new ArrayList<>(items); }
}
