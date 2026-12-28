package golden;

public final class LedgerMemory {
    private int state;

    public int step(int x) {
        state = Math.max(0, Math.min(20, state + x));
        return state;
    }
}
