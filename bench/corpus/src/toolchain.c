/* A small program with functions of different shapes, built by every compiler in bench/toolchains.mjs.
 * The measured functions are the ones named tc_*; each is kept (not inlined, not removed) and listed in a table. */
#include <stdio.h>
#include <string.h>
#include <stdlib.h>

#ifdef _MSC_VER
#define KEEP __declspec(noinline)
#else
#define KEEP __attribute__((noinline, used))
#endif

struct node { int value; struct node *next; };

KEEP int tc_add(int a, int b) { return a + b; }
KEEP int tc_sum_to(int n) { int s = 0; for (int i = 1; i <= n; i++) s += i; return s; }
KEEP unsigned tc_fib(unsigned n) { return n < 2 ? n : tc_fib(n - 1) + tc_fib(n - 2); }
KEEP int tc_gcd(int a, int b) { while (b) { int t = a % b; a = b; b = t; } return a; }
KEEP int tc_max3(int a, int b, int c) { int m = a > b ? a : b; return m > c ? m : c; }
KEEP int tc_abs_diff(int a, int b) { return a > b ? a - b : b - a; }
KEEP unsigned tc_popcount(unsigned x) { unsigned n = 0; while (x) { n += x & 1; x >>= 1; } return n; }
KEEP unsigned tc_rotl(unsigned x, unsigned k) { k &= 31; return (x << k) | (x >> ((32 - k) & 31)); }
KEEP int tc_clamp(int v, int lo, int hi) { return v < lo ? lo : v > hi ? hi : v; }
KEEP int tc_switch(int x) {
    switch (x) {
    case 0: return 10; case 1: return 21; case 2: return 32; case 3: return 43;
    case 4: return 54; case 5: return 65; case 6: return 76; default: return -1;
    }
}
KEEP int tc_list_sum(const struct node *n) { int s = 0; while (n) { s += n->value; n = n->next; } return s; }
KEEP struct node *tc_list_push(struct node *head, int v) {
    struct node *n = malloc(sizeof *n);
    if (!n) return head;
    n->value = v; n->next = head; return n;
}
KEEP size_t tc_strlen(const char *s) { size_t n = 0; while (s[n]) n++; return n; }
KEEP int tc_strcmp(const char *a, const char *b) { while (*a && *a == *b) { a++; b++; } return (unsigned char)*a - (unsigned char)*b; }
KEEP void tc_reverse(char *s) { size_t n = strlen(s); for (size_t i = 0; i < n / 2; i++) { char c = s[i]; s[i] = s[n - 1 - i]; s[n - 1 - i] = c; } }
KEEP int tc_count_char(const char *s, char c) { int n = 0; for (; *s; s++) n += *s == c; return n; }
KEEP void tc_fill(int *a, int n, int v) { for (int i = 0; i < n; i++) a[i] = v + i; }
KEEP long tc_dot(const int *a, const int *b, int n) { long s = 0; for (int i = 0; i < n; i++) s += (long)a[i] * b[i]; return s; }
KEEP int tc_bsearch(const int *a, int n, int key) {
    int lo = 0, hi = n - 1;
    while (lo <= hi) { int mid = lo + (hi - lo) / 2; if (a[mid] == key) return mid; if (a[mid] < key) lo = mid + 1; else hi = mid - 1; }
    return -1;
}
KEEP void tc_bubble(int *a, int n) {
    for (int i = 0; i < n; i++) for (int j = 0; j + 1 < n - i; j++) if (a[j] > a[j + 1]) { int t = a[j]; a[j] = a[j + 1]; a[j + 1] = t; }
}
KEEP int tc_apply(int (*f)(int, int), int a, int b) { return f(a, b); }
KEEP double tc_mean(const double *a, int n) { double s = 0; for (int i = 0; i < n; i++) s += a[i]; return n ? s / n : 0.0; }
KEEP float tc_lerp(float a, float b, float t) { return a + (b - a) * t; }
KEEP int tc_print_sum(int n) { int s = tc_sum_to(n); printf("sum %d\n", s); return s; }

#ifdef NOTABLE
/* No function pointers to them: they are known only from the calls. */
KEEP int tc_driver(int n) {
    int a[8] = {0};
    char buf[8] = "abc";
    double d[2] = {1, 2};
    struct node *h = 0;
    int s = tc_add(n, 1) + tc_sum_to(n) + (int)tc_fib(n) + tc_gcd(n, 6) + tc_max3(n, 2, 3) + tc_abs_diff(n, 5) + (int)tc_popcount(n) +
            (int)tc_rotl(n, 3) + tc_clamp(n, 0, 9) + tc_switch(n);
    h = tc_list_push(h, n);
    s += tc_list_sum(h) + (int)tc_strlen(buf) + tc_strcmp(buf, "abd");
    tc_reverse(buf);
    s += tc_count_char(buf, 'a');
    tc_fill(a, 8, n);
    s += (int)tc_dot(a, a, 8) + tc_bsearch(a, 8, n);
    tc_bubble(a, 8);
    s += tc_apply(tc_add, n, 2) + (int)tc_mean(d, 2) + (int)tc_lerp(1, 2, 0.5f);
    return s + tc_print_sum(n);
}
int main(int argc, char **argv) {
    (void)argv;
    return tc_driver(argc);
}
#else
static void *const tc_table[] = {
    (void *)tc_add, (void *)tc_sum_to, (void *)tc_fib, (void *)tc_gcd, (void *)tc_max3, (void *)tc_abs_diff, (void *)tc_popcount,
    (void *)tc_rotl, (void *)tc_clamp, (void *)tc_switch, (void *)tc_list_sum, (void *)tc_list_push, (void *)tc_strlen,
    (void *)tc_strcmp, (void *)tc_reverse, (void *)tc_count_char, (void *)tc_fill, (void *)tc_dot, (void *)tc_bsearch,
    (void *)tc_bubble, (void *)tc_apply, (void *)tc_mean, (void *)tc_lerp, (void *)tc_print_sum,
};

int main(int argc, char **argv) {
    (void)argv;
    volatile void *const *t = (volatile void *const *)tc_table;
    return argc > 100 ? (int)(long)t[argc % 24] : tc_print_sum(3);
}
#endif
