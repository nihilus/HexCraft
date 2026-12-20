int counter = 42;
static int hidden(int a) { return a * 3; }
int add(int a, int b) { return a + b + counter + hidden(a); }
