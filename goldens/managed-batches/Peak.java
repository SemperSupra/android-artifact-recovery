package golden;

public final class Peak {
    private static final PeakMemory session = new PeakMemory();

    public static int value(int x) {
        return session.step(x);
    }
}
