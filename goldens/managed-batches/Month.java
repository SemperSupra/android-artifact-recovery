package golden;

public final class Month {
    // Decimal YYYYMM. Accept years 1 through 9999.
    public static int value(int code) {
        int year = code / 100;
        int month = code % 100;
        if (year < 1 || year > 9999 || month < 1 || month > 12) return -1;
        switch (month) {
            case 2:
                if (year % 400 == 0) return 29;
                if (year % 100 == 0) return 28;
                return year % 4 == 0 ? 29 : 28;
            case 4:
            case 6:
            case 9:
            case 11:
                return 30;
            default:
                return 31;
        }
    }
}
