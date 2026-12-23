// C++ classes for tests/cpp_classes.rs: single, multiple and template inheritance, an abstract
// base, and a namespace. Built without a C++ runtime (no standard library, no exceptions).
namespace geo {
struct Shape {
    virtual int area() const = 0;
    virtual int sides() const { return 0; }
    virtual const char *name() const { return "shape"; }
};
struct Rect : Shape {
    int w, h;
    Rect(int a, int b) : w(a), h(b) {}
    int area() const override { return w * h; }
    int sides() const override { return 4; }
};
struct Square : Rect {
    Square(int a) : Rect(a, a) {}
    const char *name() const override { return "square"; }
};
struct Circle : Shape {
    int r;
    Circle(int x) : r(x) {}
    int area() const override { return 3 * r * r; }
};
} // namespace geo

struct Logger {
    virtual void log(int) {}
};
struct Tracked : geo::Rect, Logger {
    Tracked() : Rect(1, 2) {}
    void log(int v) override { w = v; }
    int area() const override { return w + h; }
};
template <typename T> struct Box {
    T v;
    virtual T get() const { return v; }
};

extern "C" int _purecall() { return 0; }
extern "C" void __cxa_pure_virtual() {}

// Volatile globals keep the objects (and so their virtual tables) from being optimised away.
geo::Shape *volatile shapes[4];
Logger *volatile logger;
Logger *volatile plain_logger;
Box<int> *volatile box;

extern "C" int start() {
    static geo::Rect r(2, 3);
    static geo::Square q(4);
    static geo::Circle c(5);
    static Tracked t;
    static Box<int> b{};
    static Logger plain;
    shapes[0] = &r;
    shapes[1] = &q;
    shapes[2] = &c;
    shapes[3] = &t;
    logger = &t;
    box = &b;
    int sum = box->get();
    for (int i = 0; i < 4; i++) sum += shapes[i]->area() + shapes[i]->sides() + (int)(long long)shapes[i]->name();
    plain_logger = &plain;
    logger->log(sum);
    plain_logger->log(sum);
    return sum;
}

#ifdef TERRAKO_HOSTED
int main() { return start(); }
#endif
