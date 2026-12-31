// Stores its arguments, to check that a call passes floating point numbers where the ABI wants them.
// No arithmetic, since some targets have no unit for it.
int got_a, got_d;
double got_b, got_e;
float got_c, got_f;

int _start(void) { return 0; }
double mix(int a, double b, float c, int d, double e, float f) {
    got_a = a, got_b = b, got_c = c, got_d = d, got_e = e, got_f = f;
    return b;
}
float small(float x, float y, int n) {
    got_a = n, got_c = x, got_f = y;
    return y;
}
double two(double x, double y) {
    got_b = x, got_e = y;
    return y;
}
