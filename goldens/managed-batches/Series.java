package golden;

public final class Series {
    private static final SeriesMemory session = new SeriesMemory();

    public static int value(int x) {
        return session.step(x);
    }
}
