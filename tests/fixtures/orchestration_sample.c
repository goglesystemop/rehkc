/* Benign static-analysis fixture. Compile for inspection; do not execute. */
const char *rea_fixture_message = "REA parallel evidence fixture";
int transform(int value) { return value * 3 + 7; }
int main(void) { return transform(4); }
