package golden;

public final class Ticket {
    private static int rate(int zone) {
        switch (zone) {
            case 1: return 30;
            case 2:
            case 3: return 45;
            case 4: return 70;
            default: return -1;
        }
    }

    public static int value(int code) {
        if (code < 100 || code > 499) return -1;
        int minutes = code % 100;
        if (minutes <= 5) return 0;
        int blocks = (minutes - 5 + 9) / 10;
        return Math.min(300, blocks * rate(code / 100));
    }
}
