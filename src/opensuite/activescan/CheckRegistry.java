package opensuite.activescan;

import java.util.List;

/** The native checks run by default. Add a new check here once it has its own test. */
public final class CheckRegistry {
    private CheckRegistry() { }

    public static List<ActiveCheck> defaultChecks() {
        return List.of(new ReflectedXssCheck(), new SqlErrorCheck(), new SqlBooleanBlindCheck(),
                new SqlTimeBlindCheck(), new OpenRedirectCheck());
    }
}
