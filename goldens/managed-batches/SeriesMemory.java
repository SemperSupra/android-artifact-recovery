package golden;

public final class SeriesMemory {
    private int state;

    public int step(int x) {
        state = x > 0 ? state + 1 : 0;
        return state;
    }
}
