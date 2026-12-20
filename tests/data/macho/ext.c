extern int outside(int);
extern int shared_value;
int (*pointer)(int) = outside;
int call(int a) { return outside(a) + shared_value; }
