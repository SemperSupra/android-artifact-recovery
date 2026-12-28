package golden;

public final class Ledger {
    private static final LedgerMemory session = new LedgerMemory();

    public static int value(int x) {
        return session.step(x);
    }
}
