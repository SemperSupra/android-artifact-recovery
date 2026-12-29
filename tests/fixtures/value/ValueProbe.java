import org.sempersupra.aar.value.Value;

public final class ValueProbe {
    public static void main(String[] args) {
        int[][] rows = {
            {0, 0, 0}, {1, 2, 3}, {2, 1, 3}, {-1, -1, 7},
            {Integer.MIN_VALUE, 0, 9}, {Integer.MAX_VALUE, Integer.MIN_VALUE, -2},
            {0, -3, 5}, {5, 0, Integer.MAX_VALUE}
        };
        for (int i = 0; i < rows.length; i++) {
            int x = rows[i][0], y = rows[i][1], z = rows[i][2];
            Value a = new Value(x, y, z);
            Value b = new Value(x, y, z);
            System.out.println("VALUE " + i + " " + a.getX() + " " + a.getY() + " " + a.getZ()
                + " " + a.hashCode() + " " + a.toString()
                + " " + a.equals(b) + " " + b.equals(a) + " " + a.equals(null)
                + " " + a.equals(new Value(x ^ 1, y, z))
                + " " + a.equals(new Value(x, y ^ 1, z))
                + " " + a.equals(new Value(x, y, z ^ 1)));
        }
    }
}
