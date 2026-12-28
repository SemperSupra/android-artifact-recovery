package golden;

public final class PeakMemory {
    private int state;

    public int step(int x) {
        if (x == 0) state = 0;
        else if (x > state) state = x;
        return state;
    }
}
