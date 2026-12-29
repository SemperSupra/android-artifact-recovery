package org.sempersupra.aar.value;

public final class Value {
    private final int x;
    private final int y;
    private final int z;

    public Value(int x, int y, int z) {
        this.x = x;
        this.y = y;
        this.z = z;
    }

    public int getX() { return x; }
    public int getY() { return y; }
    public int getZ() { return z; }

    @Override public int hashCode() {
        int h = 31 * x + y;
        return 31 * h + z;
    }

    @Override public boolean equals(Object other) {
        if (!(other instanceof Value)) return false;
        Value that = (Value) other;
        return x == that.x && y == that.y && z == that.z;
    }

    @Override public String toString() {
        return "V(" + x + "," + y + "," + z + ")";
    }
}
