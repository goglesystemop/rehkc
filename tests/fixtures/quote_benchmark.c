/* Controlled interprocedural benchmark. Source is holdout, never model input.
 * Compile with -O0 -fno-inline -fno-ipa-stack-alignment -fno-pie -no-pie
 * -fwrapv -fno-stack-protector (ordinary SysV call alignment, no IPA shortcut).
 */
__attribute__((noinline)) int normalize_units(int x) {
    if (x < 0) return 0;
    if (x > 20) return 20;
    return x;
}
__attribute__((noinline)) int base_charge(int x) { return 30 + x * 7; }
__attribute__((noinline)) int discount_charge(int x) { if (x < 5) return 0; return x * 2; }
__attribute__((noinline)) int delivery_charge(int x) { if (x >= 10) return 0; return 12; }
__attribute__((noinline)) int loop_charge(int x) {
    int total = 0;
    for (int i = 0; i < 3; i++) total += x + i;
    return total;
}
__attribute__((noinline)) int quote_total(int x) {
    int units = normalize_units(x);
    int base = base_charge(units);
    int discount = discount_charge(units);
    int delivery = delivery_charge(units);
    int extra = loop_charge(units);
    return base - discount + delivery + extra;
}
int main(void) { return 0; }
