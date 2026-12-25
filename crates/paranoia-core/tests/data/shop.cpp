// C++ for tests/cpp_classes.rs `classes_in_pseudocode`: virtual functions that read members, objects built where they
// are used, and virtual calls through a base pointer and on objects of a known class.
#include <cstdio>

struct Item {
    virtual ~Item() {}
    virtual int price(int n) = 0;
    virtual const char *label() const { return "an item"; }
    int id;
    long stock;
};
struct Card {
    long v[4];
};
struct Book : Item {
    int pages;
    Book(int p) {
        pages = p;
        id = 7;
        stock = 100;
    }
    int price(int n) override { return n * pages + id; }
    // Returned in a buffer whose address is passed before `this`.
    virtual Card card() const { return Card{{pages, id, stock, pages + id}}; }
};
struct Pen : Item {
    char color;
    Pen() {
        color = 'r';
        id = 1;
        stock = 3;
    }
    int price(int n) override { return n + (int)stock; }
    const char *label() const override { return "a pen"; }
};

__attribute__((noinline)) int total(Item **v, int n) {
    int s = 0;
    for (int i = 0; i < n; i++) {
        s += v[i]->price(i);
        puts(v[i]->label());
    }
    return s;
}

int main(int c, char **) {
    Book *book = new Book(c);
    Pen *pen = new Pen;
    Item *v[2] = {book, pen};
    int t = total(v, 2);
    delete book;
    delete pen;
    return t;
}
